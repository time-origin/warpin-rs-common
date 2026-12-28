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

static os_unfair_lock g_picker_deliver_lock = OS_UNFAIR_LOCK_INIT;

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

static void warpin_macos_invoke_callback_with_paths(
    NSArray<NSString *> *paths,
    void (^deliver)(const char *const *paths, size_t count, const char *err_utf8)
) {
    if (paths == nil || paths.count == 0) {
        deliver(NULL, 0, NULL);
        return;
    }
    size_t count = (size_t)paths.count;
    const char **cPaths = (const char **)calloc(count, sizeof(const char *));
    if (cPaths == NULL) {
        deliver(NULL, 0, "memory allocation failed");
        return;
    }
    size_t outCount = 0;
    for (NSString *p in paths) {
        const char *utf8 = [p UTF8String];
        if (utf8 != NULL && utf8[0] != '\0') {
            cPaths[outCount++] = utf8;
        }
    }
    deliver(cPaths, outCount, NULL);
    free(cPaths);
}

/// Presents a non-blocking native macOS `NSOpenPanel` on the main UI thread.
///
/// Ownership contract:
/// - Returns `false` ONLY before dispatching or invoking `callback` (caller retains `ctx`).
/// - Returns `true` when dispatched; `callback(ctx, ...)` is guaranteed to be invoked
///   EXACTLY ONCE (with selected regular file paths, empty list on Cancel, or an error string).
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

        __block BOOL delivered = NO;
        void (^deliver)(const char *const *paths, size_t count, const char *err_utf8) =
            ^(const char *const *paths, size_t count, const char *err_utf8) {
                os_unfair_lock_lock(&g_picker_deliver_lock);
                if (delivered) {
                    os_unfair_lock_unlock(&g_picker_deliver_lock);
                    return;
                }
                delivered = YES;
                os_unfair_lock_unlock(&g_picker_deliver_lock);
                callback(ctx, paths, count, err_utf8);
            };

        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    NSOpenPanel *panel = [NSOpenPanel openPanel];
                    if (panel == nil) {
                        deliver(NULL, 0, "failed to create NSOpenPanel");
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
                                    deliver(NULL, 0, NULL);
                                    return;
                                }
                                NSArray<NSString *> *validPaths =
                                    warpin_macos_filter_regular_file_urls(panel.URLs);
                                warpin_macos_invoke_callback_with_paths(validPaths, deliver);
                            } @catch (NSException *exception) {
                                NSString *reason =
                                    exception.reason ?: exception.name ?: @"NSOpenPanel completion exception";
                                deliver(NULL, 0, [reason UTF8String]);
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
                    deliver(NULL, 0, [reason UTF8String]);
                }
            }
        });
        return true;
    }
}

// ---------------------------------------------------------------------------
// Internal test helper exercising the ObjC URL filtering path without a GUI.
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
            warpin_macos_invoke_callback_with_paths(
                validPaths,
                ^(const char *const *paths, size_t count, const char *err_utf8) {
                    callback(ctx, paths, count, err_utf8);
                }
            );
        } @catch (NSException *exception) {
            NSString *reason =
                exception.reason ?: exception.name ?: @"NSOpenPanel filter test exception";
            callback(ctx, NULL, 0, [reason UTF8String]);
        }
    }
}
