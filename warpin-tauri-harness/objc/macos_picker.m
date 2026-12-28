#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <os/lock.h>
#import <stdbool.h>
#import <stddef.h>
#import <stdlib.h>

typedef void (*WarpinMacosPickerCallback)(
    void *ctx,
    const char *const *paths_utf8,
    size_t path_count,
    const char *error_utf8
);

/// ARC-managed single-delivery guard wrapping `(callback, ctx)`.
///
/// Guarantees `callback(ctx, ...)` is invoked EXACTLY ONCE across normal completion,
/// cancellation, Objective-C exception, or premature GCD/AppKit block deallocation
/// (via `-dealloc`), preventing both `Box` leaks and double-frees.
@interface WarpinMacosPickerDelivery : NSObject
- (instancetype)initWithCallback:(WarpinMacosPickerCallback)callback
                             ctx:(void *)ctx;
- (void)deliverPaths:(const char *const *)paths
               count:(size_t)count
               error:(const char *)errUtf8;
@end

@implementation WarpinMacosPickerDelivery {
    os_unfair_lock _lock;
    BOOL _delivered;
    WarpinMacosPickerCallback _callback;
    void *_ctx;
}

- (instancetype)initWithCallback:(WarpinMacosPickerCallback)callback
                             ctx:(void *)ctx {
    if (callback == NULL) {
        return nil;
    }
    self = [super init];
    if (self != nil) {
        _lock = OS_UNFAIR_LOCK_INIT;
        _delivered = NO;
        _callback = callback;
        _ctx = ctx;
    }
    return self;
}

- (void)deliverPaths:(const char *const *)paths
               count:(size_t)count
               error:(const char *)errUtf8 {
    os_unfair_lock_lock(&_lock);
    if (_delivered) {
        os_unfair_lock_unlock(&_lock);
        return;
    }
    _delivered = YES;
    WarpinMacosPickerCallback cb = _callback;
    void *ctx = _ctx;
    _callback = NULL;
    _ctx = NULL;
    os_unfair_lock_unlock(&_lock);

    if (cb != NULL) {
        cb(ctx, paths, count, errUtf8);
    }
}

- (void)dealloc {
    [self deliverPaths:NULL count:0 error:"native file picker dismissed before completion"];
}

@end

static NSArray<NSString *> *warpin_macos_filter_regular_file_urls(NSArray<NSURL *> *urls) {
    if (urls == nil || urls.count == 0) {
        return @[];
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *validPaths = [NSMutableArray arrayWithCapacity:urls.count];
    NSMutableSet<NSString *> *seen = [NSMutableSet setWithCapacity:urls.count];

    for (NSURL *url in urls) {
        if (![url isKindOfClass:[NSURL class]] || !url.isFileURL) {
            continue;
        }
        NSString *path = url.path;
        if (path.length == 0) {
            continue;
        }
        NSString *resolved = [path stringByResolvingSymlinksInPath];
        if (resolved.length == 0) {
            resolved = path;
        }
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:resolved isDirectory:&isDir] || isDir) {
            continue;
        }
        NSDictionary<NSFileAttributeKey, id> *attrs =
            [fm attributesOfItemAtPath:resolved error:nil];
        if (attrs == nil || ![attrs[NSFileType] isEqualToString:NSFileTypeRegular]) {
            continue;
        }
        if (![seen containsObject:resolved]) {
            [seen addObject:resolved];
            [validPaths addObject:resolved];
        }
    }
    return validPaths;
}

static void warpin_macos_deliver_paths(
    WarpinMacosPickerDelivery *delivery,
    NSArray<NSString *> *paths
) {
    if (paths == nil || paths.count == 0) {
        [delivery deliverPaths:NULL count:0 error:NULL];
        return;
    }
    size_t count = (size_t)paths.count;
    const char **cPaths = (const char **)calloc(count, sizeof(const char *));
    if (cPaths == NULL) {
        [delivery deliverPaths:NULL count:0 error:"memory allocation failed"];
        return;
    }
    size_t outCount = 0;
    for (NSString *p in paths) {
        const char *utf8 = [p UTF8String];
        if (utf8 != NULL && utf8[0] != '\0') {
            cPaths[outCount++] = utf8;
        }
    }
    [delivery deliverPaths:cPaths count:outCount error:NULL];
    free(cPaths);
}

/// Presents a non-blocking native macOS `NSOpenPanel` on the main UI thread.
///
/// Ownership contract:
/// - Returns `false` ONLY before retaining or invoking `callback` (caller retains `ctx`).
/// - Returns `true` when dispatched; `WarpinMacosPickerDelivery` guarantees `callback(ctx, ...)`
///   is invoked EXACTLY ONCE (including if GCD/AppKit drops the block or sheet before completion).
bool warpin_macos_pick_local_files(
    void *ns_window_ptr,
    bool allow_multiple,
    const char *title_utf8,
    WarpinMacosPickerCallback callback,
    void *ctx
) {
    if (callback == NULL) {
        return false;
    }

    @autoreleasepool {
        WarpinMacosPickerDelivery *delivery =
            [[WarpinMacosPickerDelivery alloc] initWithCallback:callback ctx:ctx];
        if (delivery == nil) {
            return false;
        }

        // Copy C string & capture weak host NSWindow BEFORE leaving the caller's stack frame.
        NSString *titleStr = nil;
        if (title_utf8 != NULL && title_utf8[0] != '\0') {
            titleStr = [NSString stringWithUTF8String:title_utf8];
        }

        NSWindow * __weak weakHostWindow = nil;
        if (ns_window_ptr != NULL) {
            id candidate = (__bridge id)ns_window_ptr;
            if ([candidate isKindOfClass:[NSWindow class]]) {
                weakHostWindow = (NSWindow *)candidate;
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    NSOpenPanel *panel = [NSOpenPanel openPanel];
                    if (panel == nil) {
                        [delivery deliverPaths:NULL count:0 error:"failed to create NSOpenPanel"];
                        return;
                    }
                    panel.canChooseFiles = YES;
                    panel.canChooseDirectories = NO;
                    panel.allowsMultipleSelection = allow_multiple ? YES : NO;
                    panel.resolvesAliases = YES;
                    panel.canCreateDirectories = NO;
                    panel.treatsFilePackagesAsDirectories = NO;
                    if (titleStr != nil && titleStr.length > 0) {
                        panel.title = titleStr;
                    }

                    void (^completion)(NSModalResponse) = ^(NSModalResponse response) {
                        @autoreleasepool {
                            @try {
                                if (response != NSModalResponseOK) {
                                    [delivery deliverPaths:NULL count:0 error:NULL];
                                    return;
                                }
                                NSArray<NSString *> *validPaths =
                                    warpin_macos_filter_regular_file_urls(panel.URLs);
                                warpin_macos_deliver_paths(delivery, validPaths);
                            } @catch (NSException *exception) {
                                NSString *reason =
                                    exception.reason ?: exception.name ?: @"NSOpenPanel completion exception";
                                [delivery deliverPaths:NULL count:0 error:[reason UTF8String]];
                            }
                        }
                    };

                    NSWindow *hostWindow = weakHostWindow;
                    if (hostWindow != nil && hostWindow.visible && hostWindow.attachedSheet == nil) {
                        [panel beginSheetModalForWindow:hostWindow completionHandler:completion];
                    } else {
                        [panel beginWithCompletionHandler:completion];
                    }
                } @catch (NSException *exception) {
                    NSString *reason =
                        exception.reason ?: exception.name ?: @"NSOpenPanel presentation exception";
                    [delivery deliverPaths:NULL count:0 error:[reason UTF8String]];
                }
            }
        });
        return true;
    }
}

// ---------------------------------------------------------------------------
// Internal test helpers exercising ObjC URL filtering and ARC delivery dealloc.
// ---------------------------------------------------------------------------

void warpin_macos_picker_filter_paths_for_test(
    const char *const *input_paths_utf8,
    size_t input_count,
    WarpinMacosPickerCallback callback,
    void *ctx
) {
    if (callback == NULL) {
        return;
    }
    @autoreleasepool {
        WarpinMacosPickerDelivery *delivery =
            [[WarpinMacosPickerDelivery alloc] initWithCallback:callback ctx:ctx];
        if (delivery == nil) {
            return;
        }
        @try {
            NSMutableArray<NSURL *> *urls = [NSMutableArray arrayWithCapacity:input_count];
            if (input_paths_utf8 != NULL) {
                for (size_t i = 0; i < input_count; i++) {
                    const char *raw = input_paths_utf8[i];
                    if (raw == NULL || raw[0] == '\0') {
                        continue;
                    }
                    NSString *str = [NSString stringWithUTF8String:raw];
                    if (str.length > 0) {
                        NSURL *url = [NSURL fileURLWithPath:str];
                        if (url != nil) {
                            [urls addObject:url];
                        }
                    }
                }
            }
            NSArray<NSString *> *validPaths = warpin_macos_filter_regular_file_urls(urls);
            warpin_macos_deliver_paths(delivery, validPaths);
        } @catch (NSException *exception) {
            NSString *reason =
                exception.reason ?: exception.name ?: @"NSOpenPanel filter test exception";
            [delivery deliverPaths:NULL count:0 error:[reason UTF8String]];
        }
    }
}

void warpin_macos_picker_test_delivery_dealloc(
    bool deliver_before_release,
    WarpinMacosPickerCallback callback,
    void *ctx
) {
    if (callback == NULL) {
        return;
    }
    @autoreleasepool {
        WarpinMacosPickerDelivery *delivery =
            [[WarpinMacosPickerDelivery alloc] initWithCallback:callback ctx:ctx];
        if (delivery == nil) {
            return;
        }
        if (deliver_before_release) {
            [delivery deliverPaths:NULL count:0 error:NULL];
            // Repeated delivery must be ignored without invoking callback again.
            [delivery deliverPaths:NULL count:0 error:"duplicate delivery must be ignored"];
        }
        // Dropping `delivery` here triggers `-dealloc`:
        // - if undelivered, delivers dismissal error once;
        // - if already delivered, does nothing (zero double-free).
        delivery = nil;
    }
}
