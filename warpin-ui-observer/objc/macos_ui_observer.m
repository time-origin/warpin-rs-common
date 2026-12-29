#import <ApplicationServices/ApplicationServices.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <dlfcn.h>
#import <limits.h>
#import <math.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>

static double warpin_finite(double v) {
    return isfinite(v) ? v : 0.0;
}

static bool warpin_valid_pid(uint32_t pid) {
    return pid > 0 && pid <= (uint32_t)INT32_MAX;
}

static char *warpin_strdup_nsstring(NSString *str) {
    if (str == nil) {
        return strdup("");
    }
    const char *utf8 = [str UTF8String];
    return strdup(utf8 != NULL ? utf8 : "");
}

static char *warpin_json_from_object(id obj, char **out_err) {
    if (obj == nil || ![NSJSONSerialization isValidJSONObject:obj]) {
        if (out_err != NULL) {
            *out_err = strdup("object is not valid JSON");
        }
        return NULL;
    }
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (data == nil) {
        if (out_err != NULL) {
            *out_err = warpin_strdup_nsstring(err != nil ? err.localizedDescription : @"JSON serialization failed");
        }
        return NULL;
    }
    NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return warpin_strdup_nsstring(json);
}

// ARC-managed synchronized transfer box so a late ScreenCaptureKit completion handler
// never leaks a CGImageRef after a semaphore wait timeout.
@interface WarpinCaptureBox : NSObject
@property (nonatomic, assign) BOOL timedOut;
@property (nonatomic, assign) CGImageRef image;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end

@implementation WarpinCaptureBox
- (void)dealloc {
    if (_image != NULL) {
        CGImageRelease(_image);
        _image = NULL;
    }
}
@end

void warpin_macos_free_cstr(char *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}

void warpin_macos_free_bytes(uint8_t *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}

char *warpin_macos_list_windows_json(char **out_err) {
    @autoreleasepool {
        @try {
            CFArrayRef rawList = CGWindowListCopyWindowInfo(
                kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
                kCGNullWindowID
            );
            if (rawList == NULL) {
                return warpin_json_from_object(@[], out_err);
            }

            NSArray *windows = (__bridge_transfer NSArray *)rawList;
            NSMutableArray *result = [NSMutableArray arrayWithCapacity:windows.count];

            for (id entry in windows) {
                if (![entry isKindOfClass:[NSDictionary class]]) {
                    continue;
                }
                NSDictionary *info = (NSDictionary *)entry;
                NSNumber *winNum = info[(__bridge NSString *)kCGWindowNumber];
                NSNumber *ownerPid = info[(__bridge NSString *)kCGWindowOwnerPID];
                NSNumber *layer = info[(__bridge NSString *)kCGWindowLayer];
                NSString *ownerName = info[(__bridge NSString *)kCGWindowOwnerName];
                NSString *title = info[(__bridge NSString *)kCGWindowName];
                NSDictionary *boundsDict = info[(__bridge NSString *)kCGWindowBounds];

                if (![winNum isKindOfClass:[NSNumber class]] || ![ownerPid isKindOfClass:[NSNumber class]]) {
                    continue;
                }
                long long rawPid = [ownerPid longLongValue];
                if (rawPid <= 0 || rawPid > (long long)INT32_MAX) {
                    continue;
                }

                CGRect rect = CGRectZero;
                if ([boundsDict isKindOfClass:[NSDictionary class]]) {
                    CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)boundsDict, &rect);
                }

                [result addObject:@{
                    @"windowId": @([winNum unsignedIntValue]),
                    @"ownerPid": @((uint32_t)rawPid),
                    @"ownerName": [ownerName isKindOfClass:[NSString class]] ? ownerName : @"",
                    @"title": [title isKindOfClass:[NSString class]] ? title : @"",
                    @"layer": @([layer isKindOfClass:[NSNumber class]] ? [layer intValue] : 0),
                    @"bounds": @{
                        @"x": @(warpin_finite(rect.origin.x)),
                        @"y": @(warpin_finite(rect.origin.y)),
                        @"width": @(warpin_finite(rect.size.width)),
                        @"height": @(warpin_finite(rect.size.height)),
                    },
                }];
            }

            return warpin_json_from_object(result, out_err);
        } @catch (NSException *ex) {
            if (out_err != NULL) {
                NSString *msg = [NSString stringWithFormat:@"ObjC exception %@: %@", ex.name, ex.reason];
                *out_err = warpin_strdup_nsstring(msg);
            }
            return NULL;
        }
    }
}

static bool warpin_encode_cgimage_png(
    CGImageRef image,
    uint8_t **out_bytes,
    size_t *out_len,
    uint32_t *out_img_w,
    uint32_t *out_img_h,
    char **out_err
) {
    if (image == NULL) {
        if (out_err != NULL) {
            *out_err = strdup("captured CGImage was NULL");
        }
        return false;
    }

    NSMutableData *pngData = [NSMutableData data];
    CGImageDestinationRef dest = CGImageDestinationCreateWithData(
        (__bridge CFMutableDataRef)pngData,
        (__bridge CFStringRef)UTTypePNG.identifier,
        1,
        NULL
    );
    if (dest == NULL) {
        if (out_err != NULL) {
            *out_err = strdup("failed to create PNG CGImageDestination");
        }
        return false;
    }

    CGImageDestinationAddImage(dest, image, NULL);
    bool finalized = CGImageDestinationFinalize(dest);
    CFRelease(dest);

    if (!finalized || pngData.length == 0) {
        if (out_err != NULL) {
            *out_err = strdup("failed to finalize PNG image encoding");
        }
        return false;
    }

    uint8_t *buf = (uint8_t *)malloc(pngData.length);
    if (buf == NULL) {
        if (out_err != NULL) {
            *out_err = strdup("out of memory allocating PNG buffer");
        }
        return false;
    }
    memcpy(buf, pngData.bytes, pngData.length);
    *out_bytes = buf;
    *out_len = pngData.length;
    *out_img_w = (uint32_t)CGImageGetWidth(image);
    *out_img_h = (uint32_t)CGImageGetHeight(image);
    return true;
}

typedef CGImageRef (*WarpinCGWindowListCreateImageFn)(
    CGRect screenBounds,
    CGWindowListOption listOption,
    CGWindowID windowID,
    CGWindowImageOption imageOption
);

// Return codes:
// 0 = success
// 2 = window not found or owner PID mismatch (maps to ERR_SANDBOX_WINDOW_NOT_FOUND)
// 1 = capture/encoding error
int32_t warpin_macos_capture_window_png(
    uint32_t window_id,
    uint32_t expected_owner_pid,
    uint32_t max_width,
    uint8_t **out_bytes,
    size_t *out_len,
    uint32_t *out_img_w,
    uint32_t *out_img_h,
    char **out_err
) {
    @autoreleasepool {
        @try {
            if (out_bytes == NULL || out_len == NULL || out_img_w == NULL || out_img_h == NULL) {
                if (out_err != NULL) {
                    *out_err = strdup("null output parameter");
                }
                return 1;
            }
            *out_bytes = NULL;
            *out_len = 0;
            *out_img_w = 0;
            *out_img_h = 0;

            if (!warpin_valid_pid(expected_owner_pid)) {
                if (out_err != NULL) {
                    *out_err = strdup("invalid expected_owner_pid");
                }
                return 2;
            }

            if (@available(macOS 14.0, *)) {
                dispatch_semaphore_t listSem = dispatch_semaphore_create(0);
                __block SCWindow *matchedWindow = nil;
                __block NSString *listErrMsg = nil;
                NSObject *listLock = [[NSObject alloc] init];
                __block BOOL listTimedOutFlag = NO;

                [SCShareableContent getShareableContentExcludingDesktopWindows:YES
                                                           onScreenWindowsOnly:YES
                                                             completionHandler:^(SCShareableContent * _Nullable content, NSError * _Nullable error) {
                    @synchronized(listLock) {
                        if (!listTimedOutFlag) {
                            if (error != nil) {
                                listErrMsg = [error.localizedDescription copy];
                            } else if (content != nil) {
                                for (SCWindow *win in content.windows) {
                                    if (win.windowID == (CGWindowID)window_id &&
                                        win.owningApplication != nil &&
                                        win.owningApplication.processID > 0 &&
                                        (uint32_t)win.owningApplication.processID == expected_owner_pid) {
                                        matchedWindow = win;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    dispatch_semaphore_signal(listSem);
                }];

                long listWait = dispatch_semaphore_wait(
                    listSem,
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC))
                );
                SCWindow *selectedWindow = nil;
                NSString *selectedErr = nil;
                @synchronized(listLock) {
                    if (listWait != 0) {
                        listTimedOutFlag = YES;
                    } else {
                        selectedWindow = matchedWindow;
                        selectedErr = listErrMsg;
                    }
                }
                if (listWait != 0) {
                    if (out_err != NULL) {
                        *out_err = strdup("timed out querying ScreenCaptureKit shareable windows");
                    }
                    return 1;
                }
                if (selectedErr != nil) {
                    if (out_err != NULL) {
                        *out_err = warpin_strdup_nsstring(selectedErr);
                    }
                    return 1;
                }
                if (selectedWindow == nil) {
                    if (out_err != NULL) {
                        *out_err = strdup("target window not found or does not belong to allowed PID tree");
                    }
                    return 2;
                }

                SCContentFilter *filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:selectedWindow];
                SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
                cfg.showsCursor = NO;
                cfg.scalesToFit = YES;
                cfg.ignoreShadowsSingleWindow = YES;
                cfg.captureResolution = SCCaptureResolutionBest;

                double w = warpin_finite(selectedWindow.frame.size.width);
                double h = warpin_finite(selectedWindow.frame.size.height);
                if (w <= 0.0 || h <= 0.0) {
                    if (out_err != NULL) {
                        *out_err = strdup("target window has empty bounds");
                    }
                    return 2;
                }
                if (max_width > 0 && w > (double)max_width) {
                    double ratio = (double)max_width / w;
                    w = (double)max_width;
                    h = fmax(1.0, round(h * ratio));
                }
                cfg.width = (size_t)fmax(1.0, round(w));
                cfg.height = (size_t)fmax(1.0, round(h));

                dispatch_semaphore_t capSem = dispatch_semaphore_create(0);
                WarpinCaptureBox *box = [[WarpinCaptureBox alloc] init];

                [SCScreenshotManager captureImageWithFilter:filter
                                              configuration:cfg
                                          completionHandler:^(CGImageRef _Nullable sampleImage, NSError * _Nullable error) {
                    @synchronized(box) {
                        if (!box.timedOut) {
                            if (error != nil) {
                                box.errorMessage = error.localizedDescription;
                            } else if (sampleImage != NULL) {
                                box.image = CGImageRetain(sampleImage);
                            }
                        }
                    }
                    dispatch_semaphore_signal(capSem);
                }];

                long capWait = dispatch_semaphore_wait(
                    capSem,
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC))
                );
                CGImageRef localImage = NULL;
                NSString *localErr = nil;
                @synchronized(box) {
                    if (capWait != 0) {
                        box.timedOut = YES;
                    } else {
                        if (box.image != NULL) {
                            localImage = CGImageRetain(box.image);
                        }
                        localErr = box.errorMessage;
                    }
                }

                if (capWait != 0) {
                    if (out_err != NULL) {
                        *out_err = strdup("timed out capturing window screenshot via ScreenCaptureKit");
                    }
                    return 1;
                }
                if (localErr != nil || localImage == NULL) {
                    if (localImage != NULL) {
                        CGImageRelease(localImage);
                    }
                    if (out_err != NULL) {
                        *out_err = warpin_strdup_nsstring(localErr != nil ? localErr : @"window screenshot returned null image");
                    }
                    return 1;
                }

                bool ok = warpin_encode_cgimage_png(localImage, out_bytes, out_len, out_img_w, out_img_h, out_err);
                CGImageRelease(localImage);
                return ok ? 0 : 1;
            } else {
                CFArrayRef checkList = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, (CGWindowID)window_id);
                bool ownerMatches = false;
                if (checkList != NULL) {
                    NSArray *arr = (__bridge_transfer NSArray *)checkList;
                    for (id entry in arr) {
                        if (![entry isKindOfClass:[NSDictionary class]]) {
                            continue;
                        }
                        NSNumber *ownerPid = ((NSDictionary *)entry)[(__bridge NSString *)kCGWindowOwnerPID];
                        if ([ownerPid isKindOfClass:[NSNumber class]] &&
                            [ownerPid longLongValue] > 0 &&
                            (uint32_t)[ownerPid unsignedIntValue] == expected_owner_pid) {
                            ownerMatches = true;
                            break;
                        }
                    }
                }
                if (!ownerMatches) {
                    if (out_err != NULL) {
                        *out_err = strdup("target window not found or does not belong to allowed PID tree");
                    }
                    return 2;
                }

                WarpinCGWindowListCreateImageFn fn = (WarpinCGWindowListCreateImageFn)dlsym(RTLD_DEFAULT, "CGWindowListCreateImage");
                if (fn == NULL) {
                    if (out_err != NULL) {
                        *out_err = strdup("CGWindowListCreateImage symbol unavailable");
                    }
                    return 1;
                }
                CGImageRef img = fn(
                    CGRectNull,
                    kCGWindowListOptionIncludingWindow,
                    (CGWindowID)window_id,
                    kCGWindowImageBoundsIgnoreFraming | kCGWindowImageBestResolution
                );
                if (img == NULL) {
                    if (out_err != NULL) {
                        *out_err = strdup("window image capture returned NULL");
                    }
                    return 1;
                }
                bool ok = warpin_encode_cgimage_png(img, out_bytes, out_len, out_img_w, out_img_h, out_err);
                CGImageRelease(img);
                return ok ? 0 : 1;
            }
        } @catch (NSException *ex) {
            if (out_err != NULL) {
                NSString *msg = [NSString stringWithFormat:@"ObjC exception %@: %@", ex.name, ex.reason];
                *out_err = warpin_strdup_nsstring(msg);
            }
            return 1;
        }
    }
}

static NSString *warpin_ax_copy_string(AXUIElementRef elem, CFStringRef attr) {
    CFTypeRef val = NULL;
    if (AXUIElementCopyAttributeValue(elem, attr, &val) != kAXErrorSuccess || val == NULL) {
        return nil;
    }
    id bridged = (__bridge_transfer id)val;
    if ([bridged isKindOfClass:[NSString class]]) {
        return (NSString *)bridged;
    }
    if ([bridged isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)bridged stringValue];
    }
    return nil;
}

static NSNumber *warpin_ax_copy_bool(AXUIElementRef elem, CFStringRef attr) {
    CFTypeRef val = NULL;
    if (AXUIElementCopyAttributeValue(elem, attr, &val) != kAXErrorSuccess || val == NULL) {
        return nil;
    }
    id bridged = (__bridge_transfer id)val;
    if ([bridged isKindOfClass:[NSNumber class]]) {
        return @([(NSNumber *)bridged boolValue]);
    }
    return nil;
}

static NSDictionary *warpin_ax_copy_frame(AXUIElementRef elem) {
    CFTypeRef posVal = NULL;
    CFTypeRef sizeVal = NULL;
    if (AXUIElementCopyAttributeValue(elem, kAXPositionAttribute, &posVal) != kAXErrorSuccess || posVal == NULL) {
        return nil;
    }
    if (AXUIElementCopyAttributeValue(elem, kAXSizeAttribute, &sizeVal) != kAXErrorSuccess || sizeVal == NULL) {
        CFRelease(posVal);
        return nil;
    }

    CGPoint pt = CGPointZero;
    CGSize sz = CGSizeZero;
    bool gotPos = (CFGetTypeID(posVal) == AXValueGetTypeID()) &&
        AXValueGetValue((AXValueRef)posVal, kAXValueCGPointType, &pt);
    bool gotSize = (CFGetTypeID(sizeVal) == AXValueGetTypeID()) &&
        AXValueGetValue((AXValueRef)sizeVal, kAXValueCGSizeType, &sz);

    CFRelease(posVal);
    CFRelease(sizeVal);

    if (!gotPos || !gotSize || !isfinite(pt.x) || !isfinite(pt.y) || !isfinite(sz.width) || !isfinite(sz.height)) {
        return nil;
    }
    return @{
        @"x": @(pt.x),
        @"y": @(pt.y),
        @"width": @(sz.width),
        @"height": @(sz.height),
    };
}

static NSArray<NSString *> *warpin_ax_copy_actions(AXUIElementRef elem) {
    CFArrayRef actionsRef = NULL;
    if (AXUIElementCopyActionNames(elem, &actionsRef) != kAXErrorSuccess || actionsRef == NULL) {
        return @[];
    }
    if (CFGetTypeID(actionsRef) != CFArrayGetTypeID()) {
        CFRelease(actionsRef);
        return @[];
    }
    NSArray *raw = (__bridge_transfer NSArray *)actionsRef;
    NSMutableArray<NSString *> *out = [NSMutableArray arrayWithCapacity:raw.count];
    for (id item in raw) {
        if ([item isKindOfClass:[NSString class]]) {
            [out addObject:(NSString *)item];
        }
    }
    return out;
}

static NSString *warpin_safe_nsstring_cap(NSString *str, NSUInteger maxUnits) {
    if (str == nil || str.length <= maxUnits) {
        return str;
    }
    NSRange seq = [str rangeOfComposedCharacterSequenceAtIndex:maxUnits];
    NSUInteger cut = seq.location;
    if (cut == NSNotFound || cut > str.length) {
        cut = maxUnits;
    }
    return [str substringToIndex:cut];
}

static void warpin_ax_traverse(
    AXUIElementRef elem,
    NSString *axPath,
    uint32_t depth,
    uint32_t maxDepth,
    uint32_t maxNodes,
    CFAbsoluteTime deadline,
    NSMutableArray *nodes,
    bool *truncated
) {
    if (nodes.count >= maxNodes || CFAbsoluteTimeGetCurrent() >= deadline) {
        *truncated = true;
        return;
    }

    NSString *role = warpin_ax_copy_string(elem, kAXRoleAttribute);
    NSString *subrole = warpin_ax_copy_string(elem, kAXSubroleAttribute);
    NSString *title = warpin_ax_copy_string(elem, kAXTitleAttribute);
    NSString *label = warpin_ax_copy_string(elem, kAXDescriptionAttribute);
    NSNumber *enabled = warpin_ax_copy_bool(elem, kAXEnabledAttribute);
    NSNumber *focused = warpin_ax_copy_bool(elem, kAXFocusedAttribute);
    NSDictionary *frame = warpin_ax_copy_frame(elem);
    NSArray<NSString *> *actions = warpin_ax_copy_actions(elem);

    // SECURITY INVARIANT: Never read raw value of AXSecureTextField; always emit "[REDACTED]".
    bool isSecureField =
        (role != nil && [role isEqualToString:@"AXSecureTextField"]) ||
        (subrole != nil && [subrole isEqualToString:@"AXSecureTextField"]);
    NSString *value = nil;
    if (isSecureField) {
        value = @"[REDACTED]";
    } else {
        value = warpin_safe_nsstring_cap(warpin_ax_copy_string(elem, kAXValueAttribute), 512);
    }

    NSMutableDictionary *node = [NSMutableDictionary dictionary];
    node[@"axPath"] = axPath;
    node[@"role"] = role != nil ? role : @"AXUnknown";
    if (subrole != nil) {
        node[@"subrole"] = subrole;
    }
    if (title != nil) {
        node[@"title"] = warpin_safe_nsstring_cap(title, 512);
    }
    if (label != nil) {
        node[@"label"] = warpin_safe_nsstring_cap(label, 512);
    }
    if (value != nil) {
        node[@"value"] = value;
    }
    if (enabled != nil) {
        node[@"enabled"] = enabled;
    }
    if (focused != nil) {
        node[@"focused"] = focused;
    }
    if (frame != nil) {
        node[@"frame"] = frame;
    }
    node[@"actions"] = actions;
    [nodes addObject:node];

    CFTypeRef childrenRef = NULL;
    if (AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute, &childrenRef) != kAXErrorSuccess || childrenRef == NULL) {
        return;
    }
    if (CFGetTypeID(childrenRef) != CFArrayGetTypeID()) {
        CFRelease(childrenRef);
        return;
    }
    NSArray *children = (__bridge_transfer NSArray *)childrenRef;
    if (children.count == 0) {
        return;
    }

    if (depth >= maxDepth) {
        *truncated = true;
        return;
    }

    for (NSUInteger i = 0; i < children.count; i++) {
        if (nodes.count >= maxNodes || CFAbsoluteTimeGetCurrent() >= deadline) {
            *truncated = true;
            break;
        }
        CFTypeRef childRef = (__bridge CFTypeRef)children[i];
        if (childRef == NULL || CFGetTypeID(childRef) != AXUIElementGetTypeID()) {
            continue;
        }
        NSString *childPath = [NSString stringWithFormat:@"%@/%lu", axPath, (unsigned long)i];
        warpin_ax_traverse(
            (AXUIElementRef)childRef,
            childPath,
            depth + 1,
            maxDepth,
            maxNodes,
            deadline,
            nodes,
            truncated
        );
    }
}

char *warpin_macos_read_ax_tree_json(
    uint32_t target_pid,
    uint32_t max_depth,
    uint32_t max_nodes,
    char **out_err
) {
    @autoreleasepool {
        @try {
            if (!warpin_valid_pid(target_pid)) {
                if (out_err != NULL) {
                    *out_err = strdup("invalid target_pid");
                }
                return NULL;
            }

            AXUIElementRef app = AXUIElementCreateApplication((pid_t)target_pid);
            if (app == NULL) {
                if (out_err != NULL) {
                    *out_err = strdup("AXUIElementCreateApplication returned NULL");
                }
                return NULL;
            }
            AXUIElementSetMessagingTimeout(app, 1.0f);

            CFTypeRef windowsRef = NULL;
            AXError winErr = AXUIElementCopyAttributeValue(app, kAXWindowsAttribute, &windowsRef);
            CFRelease(app);

            if (winErr != kAXErrorSuccess || windowsRef == NULL) {
                if (out_err != NULL) {
                    NSString *msg = [NSString stringWithFormat:@"failed to read AXWindows for pid %u (AXError %d)", target_pid, (int)winErr];
                    *out_err = warpin_strdup_nsstring(msg);
                }
                return NULL;
            }
            if (CFGetTypeID(windowsRef) != CFArrayGetTypeID()) {
                CFRelease(windowsRef);
                if (out_err != NULL) {
                    *out_err = strdup("AXWindows attribute was not a CFArray");
                }
                return NULL;
            }

            NSArray *windows = (__bridge_transfer NSArray *)windowsRef;
            NSMutableArray *nodes = [NSMutableArray array];
            bool truncated = false;
            NSString *firstTitle = @"";
            CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + 5.0;

            for (NSUInteger i = 0; i < windows.count; i++) {
                if (nodes.count >= max_nodes || CFAbsoluteTimeGetCurrent() >= deadline) {
                    truncated = true;
                    break;
                }
                CFTypeRef winRef = (__bridge CFTypeRef)windows[i];
                if (winRef == NULL || CFGetTypeID(winRef) != AXUIElementGetTypeID()) {
                    continue;
                }
                AXUIElementRef winElem = (AXUIElementRef)winRef;
                if (i == 0) {
                    NSString *t = warpin_ax_copy_string(winElem, kAXTitleAttribute);
                    if (t != nil) {
                        firstTitle = warpin_safe_nsstring_cap(t, 512);
                    }
                }
                NSString *rootPath = [NSString stringWithFormat:@"%lu", (unsigned long)i];
                warpin_ax_traverse(winElem, rootPath, 0, max_depth, max_nodes, deadline, nodes, &truncated);
            }

            NSDictionary *payload = @{
                @"targetPid": @(target_pid),
                @"windowTitle": firstTitle,
                @"nodes": nodes,
                @"truncated": @(truncated),
            };
            return warpin_json_from_object(payload, out_err);
        } @catch (NSException *ex) {
            if (out_err != NULL) {
                NSString *msg = [NSString stringWithFormat:@"ObjC exception %@: %@", ex.name, ex.reason];
                *out_err = warpin_strdup_nsstring(msg);
            }
            return NULL;
        }
    }
}

int32_t warpin_macos_perform_ax_action(
    uint32_t target_pid,
    const char *ax_path_cstr,
    const char *action_kind_cstr,
    const char *value_cstr,
    char **out_err
) {
    @autoreleasepool {
        @try {
            if (!warpin_valid_pid(target_pid)) {
                if (out_err != NULL) {
                    *out_err = strdup("invalid target_pid");
                }
                return 1;
            }
            if (ax_path_cstr == NULL || action_kind_cstr == NULL) {
                if (out_err != NULL) {
                    *out_err = strdup("ax_path and action_kind must not be NULL");
                }
                return 1;
            }

            NSString *axPath = [NSString stringWithUTF8String:ax_path_cstr];
            NSString *actionKind = [NSString stringWithUTF8String:action_kind_cstr];
            NSArray<NSString *> *parts = [axPath componentsSeparatedByString:@"/"];
            if (parts.count == 0) {
                if (out_err != NULL) {
                    *out_err = strdup("empty ax_path");
                }
                return 1;
            }

            AXUIElementRef app = AXUIElementCreateApplication((pid_t)target_pid);
            if (app == NULL) {
                if (out_err != NULL) {
                    *out_err = strdup("AXUIElementCreateApplication returned NULL");
                }
                return 1;
            }
            AXUIElementSetMessagingTimeout(app, 1.0f);

            CFTypeRef windowsRef = NULL;
            AXError winErr = AXUIElementCopyAttributeValue(app, kAXWindowsAttribute, &windowsRef);
            CFRelease(app);

            if (winErr != kAXErrorSuccess || windowsRef == NULL) {
                if (out_err != NULL) {
                    NSString *msg = [NSString stringWithFormat:@"failed to read AXWindows for pid %u (AXError %d)", target_pid, (int)winErr];
                    *out_err = warpin_strdup_nsstring(msg);
                }
                return 1;
            }
            if (CFGetTypeID(windowsRef) != CFArrayGetTypeID()) {
                CFRelease(windowsRef);
                if (out_err != NULL) {
                    *out_err = strdup("AXWindows attribute was not a CFArray");
                }
                return 1;
            }

            NSArray *windows = (__bridge_transfer NSArray *)windowsRef;
            NSInteger winIdx = [parts[0] integerValue];
            if (winIdx < 0 || (NSUInteger)winIdx >= windows.count) {
                if (out_err != NULL) {
                    *out_err = strdup("ax_path window index out of range");
                }
                return 1;
            }

            CFTypeRef rootRef = (__bridge CFTypeRef)windows[(NSUInteger)winIdx];
            if (rootRef == NULL || CFGetTypeID(rootRef) != AXUIElementGetTypeID()) {
                if (out_err != NULL) {
                    *out_err = strdup("ax_path window entry is not an AXUIElement");
                }
                return 1;
            }

            AXUIElementRef current = (AXUIElementRef)CFRetain(rootRef);
            for (NSUInteger step = 1; step < parts.count; step++) {
                CFTypeRef childrenRef = NULL;
                AXError childErr = AXUIElementCopyAttributeValue(current, kAXChildrenAttribute, &childrenRef);
                CFRelease(current);
                current = NULL;

                if (childErr != kAXErrorSuccess || childrenRef == NULL) {
                    if (out_err != NULL) {
                        *out_err = strdup("ax_path traversal failed: node has no children");
                    }
                    return 1;
                }
                if (CFGetTypeID(childrenRef) != CFArrayGetTypeID()) {
                    CFRelease(childrenRef);
                    if (out_err != NULL) {
                        *out_err = strdup("AXChildren attribute was not a CFArray");
                    }
                    return 1;
                }
                NSArray *children = (__bridge_transfer NSArray *)childrenRef;
                NSInteger childIdx = [parts[step] integerValue];
                if (childIdx < 0 || (NSUInteger)childIdx >= children.count) {
                    if (out_err != NULL) {
                        *out_err = strdup("ax_path child index out of range");
                    }
                    return 1;
                }
                CFTypeRef nextRef = (__bridge CFTypeRef)children[(NSUInteger)childIdx];
                if (nextRef == NULL || CFGetTypeID(nextRef) != AXUIElementGetTypeID()) {
                    if (out_err != NULL) {
                        *out_err = strdup("ax_path child entry is not an AXUIElement");
                    }
                    return 1;
                }
                current = (AXUIElementRef)CFRetain(nextRef);
            }

            AXError actErr = kAXErrorFailure;
            if ([actionKind isEqualToString:@"press"]) {
                actErr = AXUIElementPerformAction(current, kAXPressAction);
            } else if ([actionKind isEqualToString:@"set_value"]) {
                NSString *valStr = value_cstr != NULL ? [NSString stringWithUTF8String:value_cstr] : @"";
                actErr = AXUIElementSetAttributeValue(current, kAXValueAttribute, (__bridge CFStringRef)valStr);
            } else {
                CFRelease(current);
                if (out_err != NULL) {
                    *out_err = strdup("unsupported native AX action kind");
                }
                return 1;
            }

            CFRelease(current);
            if (actErr != kAXErrorSuccess) {
                if (out_err != NULL) {
                    NSString *msg = [NSString stringWithFormat:@"AX action '%@' failed with AXError %d", actionKind, (int)actErr];
                    *out_err = warpin_strdup_nsstring(msg);
                }
                return 1;
            }
            return 0;
        } @catch (NSException *ex) {
            if (out_err != NULL) {
                NSString *msg = [NSString stringWithFormat:@"ObjC exception %@: %@", ex.name, ex.reason];
                *out_err = warpin_strdup_nsstring(msg);
            }
            return 1;
        }
    }
}
