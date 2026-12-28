#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <stdbool.h>
#import <stddef.h>
#import <stdint.h>

enum {
    WARPIN_DRAG_FLAG_HAS_FILE_URLS = 1 << 0,
    WARPIN_DRAG_FLAG_HANDLED_PROMISES = 1 << 1,
    WARPIN_DRAG_FLAG_HANDLED_STAGED_MEDIA = 1 << 2,
};

typedef struct {
    void (*on_file_url)(
        void *ctx,
        const char *path_utf8,
        size_t total_url_count,
        const uint8_t *fallback_pb_bytes,
        size_t fallback_pb_len,
        const char *fallback_pb_mime_utf8
    );
    void (*on_promised_files)(
        void *ctx,
        const char *const *paths_utf8,
        size_t path_count,
        const char *cleanup_dir_utf8
    );
    void (*on_staged_media)(
        void *ctx,
        const char *file_name_utf8,
        const char *media_type_utf8,
        const uint8_t *bytes,
        size_t len
    );
    size_t (*get_promise_root)(
        void *ctx,
        char *out_buf,
        size_t out_cap
    );
} WarpinMacosDragCallbacks;

typedef BOOL (*PerformDragIMP)(id, SEL, id<NSDraggingInfo>);
typedef NSDragOperation (*DraggingUpdatedIMP)(id, SEL, id<NSDraggingInfo>);

static os_unfair_lock g_install_lock = OS_UNFAIR_LOCK_INIT;
static BOOL g_swizzled = NO;
static PerformDragIMP g_orig_perform_drag = NULL;
static DraggingUpdatedIMP g_orig_dragging_entered = NULL;
static DraggingUpdatedIMP g_orig_dragging_updated = NULL;
static WarpinMacosDragCallbacks g_callbacks = {0};
static void *g_callback_ctx = NULL;
static uint64_t g_max_staged_bytes = 20ULL * 1024ULL * 1024ULL;
static NSOperationQueue *g_promise_queue = NULL;

static NSOperationQueue *warpin_promise_queue(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        g_promise_queue = [[NSOperationQueue alloc] init];
        g_promise_queue.name = @"io.warpin.tauri-harness.drag-promises";
        g_promise_queue.maxConcurrentOperationCount = 4;
    });
    return g_promise_queue;
}

static NSArray<NSPasteboardType> *warpin_supported_memory_media_types(void) {
    return @[
        @"public.png",
        @"public.jpeg",
        @"public.webp",
        @"public.tiff",
        @"public.mpeg-4",
    ];
}

static NSData *warpin_extract_pasteboard_media(
    NSPasteboard *pb,
    uint64_t max_bytes,
    NSString **out_mime,
    NSString **out_ext
) {
    if (pb == nil) {
        return nil;
    }

    struct {
        __unsafe_unretained NSString *uti;
        __unsafe_unretained NSString *mime;
        __unsafe_unretained NSString *ext;
        BOOL convert_tiff_to_png;
    } const candidates[] = {
        {@"public.png", @"image/png", @"png", NO},
        {@"public.jpeg", @"image/jpeg", @"jpg", NO},
        {@"public.webp", @"image/webp", @"webp", NO},
        {@"public.tiff", @"image/png", @"png", YES},
        {@"public.mpeg-4", @"video/mp4", @"mp4", NO},
    };

    const size_t count = sizeof(candidates) / sizeof(candidates[0]);
    for (size_t i = 0; i < count; i++) {
        NSData *raw = [pb dataForType:candidates[i].uti];
        if (raw == nil || raw.length == 0) {
            continue;
        }
        // Guard against unbounded TIFF or media blobs before decoding.
        if ((uint64_t)raw.length > max_bytes && !candidates[i].convert_tiff_to_png) {
            continue;
        }
        if (candidates[i].convert_tiff_to_png) {
            // Allow slightly larger raw uncompressed TIFF up to 4x cap, then check PNG output <= max_bytes.
            if ((uint64_t)raw.length > max_bytes * 4ULL) {
                continue;
            }
            NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithData:raw];
            if (rep == nil) {
                continue;
            }
            NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            if (png == nil || png.length == 0 || (uint64_t)png.length > max_bytes) {
                continue;
            }
            if (out_mime != NULL) *out_mime = @"image/png";
            if (out_ext != NULL) *out_ext = @"png";
            return png;
        }
        if (out_mime != NULL) *out_mime = candidates[i].mime;
        if (out_ext != NULL) *out_ext = candidates[i].ext;
        return raw;
    }
    return nil;
}

static NSString *warpin_derive_staged_filename(NSPasteboard *pb, NSString *fallback_ext) {
    NSString *candidate = [pb stringForType:@"public.url-name"];
    if (candidate.length > 0) {
        NSString *base = [[candidate lastPathComponent]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (base.length > 0 && base.length <= 120 && ![base containsString:@"/"]) {
            if ([base pathExtension].length > 0) {
                return base;
            }
            return [NSString stringWithFormat:@"%@.%@", base, fallback_ext];
        }
    }
    return [NSString stringWithFormat:@"dropped-media.%@", fallback_ext];
}

static BOOL warpin_pasteboard_has_promises_or_media(NSPasteboard *pb) {
    if (pb == nil) {
        return NO;
    }
    if ([pb canReadObjectForClasses:@[NSFilePromiseReceiver.class] options:nil]) {
        return YES;
    }
    NSArray<NSPasteboardType> *types = [pb types];
    for (NSPasteboardType supported in warpin_supported_memory_media_types()) {
        if ([types containsObject:supported]) {
            return YES;
        }
    }
    return NO;
}

int warpin_macos_drag_inspect_pasteboard(
    void *pb_ptr,
    uint64_t max_staged_bytes,
    const WarpinMacosDragCallbacks *callbacks,
    void *ctx
) {
    if (pb_ptr == NULL || callbacks == NULL) {
        return 0;
    }

    int flags = 0;
    @autoreleasepool {
        @try {
            NSPasteboard *pb = (__bridge NSPasteboard *)pb_ptr;

            // 1. Standard & sandboxed container file URLs (Finder, WeChat, WeCom, QQ, DingTalk, Messages, Mail)
            NSDictionary *urlOptions = @{NSPasteboardURLReadingFileURLsOnlyKey: @YES};
            NSArray *urlObjects = [pb readObjectsForClasses:@[NSURL.class] options:urlOptions];
            NSMutableArray<NSURL *> *fileURLs = [NSMutableArray array];
            if ([urlObjects isKindOfClass:[NSArray class]]) {
                for (id item in urlObjects) {
                    if ([item isKindOfClass:[NSURL class]] && [(NSURL *)item isFileURL]) {
                        NSString *path = [(NSURL *)item path];
                        if (path.length > 0) {
                            [fileURLs addObject:(NSURL *)item];
                        }
                    }
                }
            }

            if (fileURLs.count == 0) {
                id plist = [pb propertyListForType:NSFilenamesPboardType];
                if ([plist isKindOfClass:[NSArray class]]) {
                    for (id item in (NSArray *)plist) {
                        if ([item isKindOfClass:[NSString class]] && [(NSString *)item length] > 0) {
                            NSURL *url = [NSURL fileURLWithPath:(NSString *)item];
                            if (url != nil) {
                                [fileURLs addObject:url];
                            }
                        }
                    }
                }
            }

            if (fileURLs.count > 0) {
                flags |= WARPIN_DRAG_FLAG_HAS_FILE_URLS;

                NSData *fallbackData = nil;
                NSString *fallbackMime = nil;
                if (fileURLs.count == 1) {
                    fallbackData = warpin_extract_pasteboard_media(
                        pb,
                        max_staged_bytes,
                        &fallbackMime,
                        NULL
                    );
                }

                const size_t total = (size_t)fileURLs.count;
                for (NSURL *url in fileURLs) {
                    BOOL started = [url startAccessingSecurityScopedResource];
                    @try {
                        NSString *path = [url path];
                        const char *utf8 = [path UTF8String];
                        if (utf8 != NULL && callbacks->on_file_url != NULL) {
                            callbacks->on_file_url(
                                ctx,
                                utf8,
                                total,
                                fallbackData != nil ? (const uint8_t *)fallbackData.bytes : NULL,
                                fallbackData != nil ? (size_t)fallbackData.length : 0,
                                fallbackMime != nil ? [fallbackMime UTF8String] : NULL
                            );
                        }
                    } @finally {
                        if (started) {
                            [url stopAccessingSecurityScopedResource];
                        }
                    }
                }
                return flags;
            }

            // 2. NSFilePromiseReceiver (Feishu/Lark, Apple Photos, Mail, iCloud, promise drags)
            NSArray *promiseObjects =
                [pb readObjectsForClasses:@[NSFilePromiseReceiver.class] options:nil];
            NSMutableArray<NSFilePromiseReceiver *> *receivers = [NSMutableArray array];
            if ([promiseObjects isKindOfClass:[NSArray class]]) {
                for (id item in promiseObjects) {
                    if ([item isKindOfClass:[NSFilePromiseReceiver class]]) {
                        [receivers addObject:(NSFilePromiseReceiver *)item];
                    }
                }
            }

            if (receivers.count > 0 && callbacks->get_promise_root != NULL &&
                callbacks->on_promised_files != NULL) {
                char root_buf[2048];
                size_t root_len = callbacks->get_promise_root(ctx, root_buf, sizeof(root_buf) - 1);
                if (root_len > 0 && root_len < sizeof(root_buf)) {
                    root_buf[root_len] = '\0';
                    NSString *rootPath = [NSString stringWithUTF8String:root_buf];
                    NSString *batchId = [[NSUUID UUID] UUIDString];
                    NSString *batchDir = [rootPath stringByAppendingPathComponent:batchId];
                    NSError *mkdirErr = nil;
                    BOOL ok = [[NSFileManager defaultManager]
                        createDirectoryAtPath:batchDir
                  withIntermediateDirectories:YES
                                   attributes:nil
                                        error:&mkdirErr];
                    if (ok) {
                        NSURL *destURL = [NSURL fileURLWithPath:batchDir isDirectory:YES];
                        NSMutableArray<NSString *> *receivedPaths = [NSMutableArray array];
                        NSLock *pathsLock = [[NSLock alloc] init];
                        dispatch_group_t group = dispatch_group_create();
                        WarpinMacosDragCallbacks cbCopy = *callbacks;
                        void *ctxCopy = ctx;
                        NSOperationQueue *queue = warpin_promise_queue();

                        for (NSFilePromiseReceiver *receiver in receivers) {
                            dispatch_group_enter(group);
                            __block NSUInteger receivedCount = 0;
                            __block NSUInteger expectedCount = 1;
                            __block BOOL registered = NO;
                            __block BOOL leftGroup = NO;
                            [receiver receivePromisedFilesAtDestination:destURL
                                                                options:@{}
                                                         operationQueue:queue
                                                                 reader:^(NSURL *fileURL, NSError *error) {
                                [pathsLock lock];
                                if (error == nil && fileURL != nil && fileURL.path.length > 0) {
                                    [receivedPaths addObject:fileURL.path];
                                }
                                receivedCount += 1;
                                BOOL shouldLeave = registered && !leftGroup && (receivedCount >= expectedCount);
                                if (shouldLeave) {
                                    leftGroup = YES;
                                }
                                [pathsLock unlock];
                                if (shouldLeave) {
                                    dispatch_group_leave(group);
                                }
                            }];
                            [pathsLock lock];
                            NSUInteger actualExpected = receiver.fileNames.count;
                            if (actualExpected > 1) {
                                expectedCount = actualExpected;
                            }
                            registered = YES;
                            BOOL shouldLeaveNow = !leftGroup && (receivedCount >= expectedCount);
                            if (shouldLeaveNow) {
                                leftGroup = YES;
                            }
                            [pathsLock unlock];
                            if (shouldLeaveNow) {
                                dispatch_group_leave(group);
                            }
                        }

                        dispatch_group_notify(group, dispatch_get_main_queue(), ^{
                            @autoreleasepool {
                                [pathsLock lock];
                                NSArray<NSString *> *snapshot = [receivedPaths copy];
                                [pathsLock unlock];

                                if (snapshot.count > 0) {
                                    const char **c_paths =
                                        (const char **)calloc(snapshot.count, sizeof(const char *));
                                    if (c_paths != NULL) {
                                        size_t valid = 0;
                                        for (NSString *p in snapshot) {
                                            const char *u = [p UTF8String];
                                            if (u != NULL) {
                                                c_paths[valid++] = u;
                                            }
                                        }
                                        if (valid > 0) {
                                            cbCopy.on_promised_files(
                                                ctxCopy,
                                                c_paths,
                                                valid,
                                                [batchDir UTF8String]
                                            );
                                        }
                                        free(c_paths);
                                    }
                                } else {
                                    [[NSFileManager defaultManager] removeItemAtPath:batchDir
                                                                               error:nil];
                                }
                            }
                        });

                        flags |= WARPIN_DRAG_FLAG_HANDLED_PROMISES;
                        return flags;
                    }
                }
            }

            // 3. Pure pasteboard memory media (Slack, Discord, Safari/Chrome images, screenshots)
            NSString *stagedMime = nil;
            NSString *stagedExt = nil;
            NSData *stagedData = warpin_extract_pasteboard_media(
                pb,
                max_staged_bytes,
                &stagedMime,
                &stagedExt
            );
            if (stagedData != nil && stagedData.length > 0 && stagedMime != nil &&
                stagedExt != nil && callbacks->on_staged_media != NULL) {
                NSString *fileName = warpin_derive_staged_filename(pb, stagedExt);
                callbacks->on_staged_media(
                    ctx,
                    [fileName UTF8String],
                    [stagedMime UTF8String],
                    (const uint8_t *)stagedData.bytes,
                    (size_t)stagedData.length
                );
                flags |= WARPIN_DRAG_FLAG_HANDLED_STAGED_MEDIA;
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
    }
    return flags;
}

static NSDragOperation warpin_swizzled_dragging_entered(
    id self,
    SEL _cmd,
    id<NSDraggingInfo> sender
) {
    NSDragOperation op = NSDragOperationNone;
    if (g_orig_dragging_entered != NULL) {
        op = g_orig_dragging_entered(self, _cmd, sender);
    }
    if (op == NSDragOperationNone && sender != nil) {
        @try {
            if (warpin_pasteboard_has_promises_or_media([sender draggingPasteboard])) {
                return NSDragOperationCopy;
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
    }
    return op;
}

static NSDragOperation warpin_swizzled_dragging_updated(
    id self,
    SEL _cmd,
    id<NSDraggingInfo> sender
) {
    NSDragOperation op = NSDragOperationNone;
    if (g_orig_dragging_updated != NULL) {
        op = g_orig_dragging_updated(self, _cmd, sender);
    }
    if (op == NSDragOperationNone && sender != nil) {
        @try {
            if (warpin_pasteboard_has_promises_or_media([sender draggingPasteboard])) {
                return NSDragOperationCopy;
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
    }
    return op;
}

static BOOL warpin_swizzled_perform_drag_operation(
    id self,
    SEL _cmd,
    id<NSDraggingInfo> sender
) {
    int flags = 0;
    if (sender != nil) {
        os_unfair_lock_lock(&g_install_lock);
        WarpinMacosDragCallbacks cb = g_callbacks;
        void *ctx = g_callback_ctx;
        uint64_t max_bytes = g_max_staged_bytes;
        os_unfair_lock_unlock(&g_install_lock);

        NSPasteboard *pb = [sender draggingPasteboard];
        if (pb != nil) {
            flags = warpin_macos_drag_inspect_pasteboard(
                (__bridge void *)pb,
                max_bytes,
                &cb,
                ctx
            );
        }
    }

    if ((flags & WARPIN_DRAG_FLAG_HAS_FILE_URLS) != 0) {
        if (g_orig_perform_drag != NULL) {
            return g_orig_perform_drag(self, _cmd, sender);
        }
        return NO;
    }

    if ((flags & (WARPIN_DRAG_FLAG_HANDLED_PROMISES | WARPIN_DRAG_FLAG_HANDLED_STAGED_MEDIA)) != 0) {
        return YES;
    }

    if (g_orig_perform_drag != NULL) {
        return g_orig_perform_drag(self, _cmd, sender);
    }
    return NO;
}

bool warpin_macos_drag_install(
    void *webview_ptr,
    uint64_t max_staged_bytes,
    const WarpinMacosDragCallbacks *callbacks,
    void *ctx
) {
    if (webview_ptr == NULL || callbacks == NULL) {
        return false;
    }

    @autoreleasepool {
        os_unfair_lock_lock(&g_install_lock);
        g_callbacks = *callbacks;
        g_callback_ctx = ctx;
        if (max_staged_bytes > 0) {
            g_max_staged_bytes = max_staged_bytes;
        }

        id webview = (__bridge id)webview_ptr;
        // Extend registered dragged types on the webview instance so AppKit delivers
        // NSFilePromiseReceiver and pure pasteboard media drags as well as file URLs.
        if ([webview isKindOfClass:[NSView class]]) {
            NSView *view = (NSView *)webview;
            NSMutableSet<NSPasteboardType> *merged =
                [NSMutableSet setWithArray:view.registeredDraggedTypes ?: @[]];
            [merged addObjectsFromArray:[NSFilePromiseReceiver readableDraggedTypes]];
            [merged addObject:@"public.file-url"];
            [merged addObjectsFromArray:warpin_supported_memory_media_types()];
            [view registerForDraggedTypes:merged.allObjects];
        }

        if (g_swizzled) {
            os_unfair_lock_unlock(&g_install_lock);
            return true;
        }

        Class cls = object_getClass(webview);
        if (cls == Nil) {
            os_unfair_lock_unlock(&g_install_lock);
            return false;
        }

        Method performMethod = class_getInstanceMethod(cls, @selector(performDragOperation:));
        if (performMethod == NULL) {
            os_unfair_lock_unlock(&g_install_lock);
            return false;
        }

        g_orig_perform_drag = (PerformDragIMP)method_getImplementation(performMethod);
        method_setImplementation(performMethod, (IMP)warpin_swizzled_perform_drag_operation);

        Method enterMethod = class_getInstanceMethod(cls, @selector(draggingEntered:));
        if (enterMethod != NULL) {
            g_orig_dragging_entered = (DraggingUpdatedIMP)method_getImplementation(enterMethod);
            method_setImplementation(enterMethod, (IMP)warpin_swizzled_dragging_entered);
        }

        Method updateMethod = class_getInstanceMethod(cls, @selector(draggingUpdated:));
        if (updateMethod != NULL) {
            g_orig_dragging_updated = (DraggingUpdatedIMP)method_getImplementation(updateMethod);
            method_setImplementation(updateMethod, (IMP)warpin_swizzled_dragging_updated);
        }

        g_swizzled = YES;
        os_unfair_lock_unlock(&g_install_lock);
        return true;
    }
}

// ---------------------------------------------------------------------------
// Internal test helpers for Rust unit tests on macOS AppKit NSPasteboard.
// ---------------------------------------------------------------------------

void *warpin_macos_test_pb_create(void) {
    NSPasteboard *pb = [NSPasteboard pasteboardWithUniqueName];
    return (__bridge_retained void *)pb;
}

void warpin_macos_test_pb_destroy(void *pb_ptr) {
    if (pb_ptr == NULL) return;
    @autoreleasepool {
        NSPasteboard *pb = (__bridge_transfer NSPasteboard *)pb_ptr;
        [pb releaseGlobally];
    }
}

bool warpin_macos_test_pb_add_file_url(void *pb_ptr, const char *path_utf8) {
    if (pb_ptr == NULL || path_utf8 == NULL) return false;
    @autoreleasepool {
        NSPasteboard *pb = (__bridge NSPasteboard *)pb_ptr;
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        return [pb writeObjects:@[url]] ? true : false;
    }
}

bool warpin_macos_test_pb_set_data(
    void *pb_ptr,
    const char *uti_utf8,
    const uint8_t *bytes,
    size_t len
) {
    if (pb_ptr == NULL || uti_utf8 == NULL || bytes == NULL || len == 0) return false;
    @autoreleasepool {
        NSPasteboard *pb = (__bridge NSPasteboard *)pb_ptr;
        NSString *uti = [NSString stringWithUTF8String:uti_utf8];
        NSData *data = [NSData dataWithBytes:bytes length:len];
        return [pb setData:data forType:uti] ? true : false;
    }
}

bool warpin_macos_test_pb_set_tiff_rgb_pixel(void *pb_ptr) {
    if (pb_ptr == NULL) return false;
    @autoreleasepool {
        NSPasteboard *pb = (__bridge NSPasteboard *)pb_ptr;
        NSBitmapImageRep *rep =
            [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
                                                    pixelsWide:4
                                                    pixelsHigh:4
                                                 bitsPerSample:8
                                               samplesPerPixel:4
                                                      hasAlpha:YES
                                                      isPlanar:NO
                                                colorSpaceName:NSCalibratedRGBColorSpace
                                                   bytesPerRow:0
                                                  bitsPerPixel:0];
        if (rep == nil) return false;
        uint8_t *buf = rep.bitmapData;
        for (NSInteger i = 0; i < 4 * 4 * 4; i += 4) {
            buf[i] = 220;
            buf[i + 1] = 60;
            buf[i + 2] = 40;
            buf[i + 3] = 255;
        }
        NSData *tiff = [rep TIFFRepresentation];
        if (tiff == nil || tiff.length == 0) return false;
        [pb clearContents];
        return [pb setData:tiff forType:@"public.tiff"] ? true : false;
    }
}
