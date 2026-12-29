#import <ApplicationServices/ApplicationServices.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <dlfcn.h>
#import <math.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>

static char *warpin_strdup_nsstring(NSString *str) {
    if (str == nil) {
        return strdup("");
    }
    const char *utf8 = [str UTF8String];
    return strdup(utf8 != NULL ? utf8 : "");
}

static char *warpin_json_from_object(id obj, char **out_err) {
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
        CFArrayRef rawList = CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (rawList == NULL) {
            return warpin_json_from_object(@[], out_err);
        }

        NSArray *windows = (__bridge_transfer NSArray *)rawList;
        NSMutableArray *result = [NSMutableArray arrayWithCapacity:windows.count];

        for (NSDictionary *info in windows) {
            NSNumber *winNum = info[(__bridge NSString *)kCGWindowNumber];
            NSNumber *ownerPid = info[(__bridge NSString *)kCGWindowOwnerPID];
            NSNumber *layer = info[(__bridge NSString *)kCGWindowLayer];
            NSString *ownerName = info[(__bridge NSString *)kCGWindowOwnerName];
            NSString *title = info[(__bridge NSString *)kCGWindowName];
            NSDictionary *boundsDict = info[(__bridge NSString *)kCGWindowBounds];

            if (winNum == nil || ownerPid == nil) {
                continue;
            }

            CGRect rect = CGRectZero;
            if (boundsDict != nil) {
                CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)boundsDict, &rect);
            }

            [result addObject:@{
                @"windowId": @([winNum unsignedIntValue]),
                @"ownerPid": @([ownerPid unsignedIntValue]),
                @"ownerName": ownerName != nil ? ownerName : @"",
                @"title": title != nil ? title : @"",
                @"layer": @(layer != nil ? [layer intValue] : 0),
                @"bounds": @{
                    @"x": @(rect.origin.x),
                    @"y": @(rect.origin.y),
                    @"width": @(rect.size.width),
                    @"height": @(rect.size.height),
                },
            }];
        }

        return warpin_json_from_object(result, out_err);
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

        if (@available(macOS 14.0, *)) {
            dispatch_semaphore_t listSem = dispatch_semaphore_create(0);
            __block SCWindow *matchedWindow = nil;
            __block NSString *listErrMsg = nil;

            [SCShareableContent getShareableContentExcludingDesktopWindows:YES
                                                       onScreenWindowsOnly:YES
                                                         completionHandler:^(SCShareableContent * _Nullable content, NSError * _Nullable error) {
                if (error != nil) {
                    listErrMsg = error.localizedDescription;
                } else if (content != nil) {
                    for (SCWindow *win in content.windows) {
                        if (win.windowID == (CGWindowID)window_id &&
                            win.owningApplication != nil &&
                            (uint32_t)win.owningApplication.processID == expected_owner_pid) {
                            matchedWindow = win;
                            break;
                        }
                    }
                }
                dispatch_semaphore_signal(listSem);
            }];

            long listTimedOut = dispatch_semaphore_wait(
                listSem,
                dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC))
            );
            if (listTimedOut != 0) {
                if (out_err != NULL) {
                    *out_err = strdup("timed out querying ScreenCaptureKit shareable windows");
                }
                return 1;
            }
            if (listErrMsg != nil) {
                if (out_err != NULL) {
                    *out_err = warpin_strdup_nsstring(listErrMsg);
                }
                return 1;
            }
            if (matchedWindow == nil) {
                if (out_err != NULL) {
                    *out_err = strdup("target window not found or does not belong to allowed PID tree");
                }
                return 2;
            }

            SCContentFilter *filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:matchedWindow];
            SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
            cfg.showsCursor = NO;
            cfg.scalesToFit = YES;
            cfg.ignoreShadowsSingleWindow = YES;
            cfg.captureResolution = SCCaptureResolutionBest;

            double w = matchedWindow.frame.size.width;
            double h = matchedWindow.frame.size.height;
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
            __block CGImageRef capturedImage = NULL;
            __block NSString *capErrMsg = nil;

            [SCScreenshotManager captureImageWithFilter:filter
                                          configuration:cfg
                                      completionHandler:^(CGImageRef _Nullable sampleImage, NSError * _Nullable error) {
                if (error != nil) {
                    capErrMsg = error.localizedDescription;
                } else if (sampleImage != NULL) {
                    capturedImage = CGImageRetain(sampleImage);
                }
                dispatch_semaphore_signal(capSem);
            }];

            long capTimedOut = dispatch_semaphore_wait(
                capSem,
                dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC))
            );
            if (capTimedOut != 0) {
                if (out_err != NULL) {
                    *out_err = strdup("timed out capturing window screenshot via ScreenCaptureKit");
                }
                return 1;
            }
            if (capErrMsg != nil || capturedImage == NULL) {
                if (capturedImage != NULL) {
                    CGImageRelease(capturedImage);
                }
                if (out_err != NULL) {
                    *out_err = warpin_strdup_nsstring(capErrMsg != nil ? capErrMsg : @"window screenshot returned null image");
                }
                return 1;
            }

            bool ok = warpin_encode_cgimage_png(capturedImage, out_bytes, out_len, out_img_w, out_img_h, out_err);
            CGImageRelease(capturedImage);
            return ok ? 0 : 1;
        } else {
            // Fallback for macOS < 14.0: strictly verify owner PID before capturing the single window ID.
            CFArrayRef checkList = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, (CGWindowID)window_id);
            bool ownerMatches = false;
            if (checkList != NULL) {
                NSArray *arr = (__bridge_transfer NSArray *)checkList;
                for (NSDictionary *info in arr) {
                    NSNumber *ownerPid = info[(__bridge NSString *)kCGWindowOwnerPID];
                    if (ownerPid != nil && [ownerPid unsignedIntValue] == expected_owner_pid) {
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

    if (!gotPos || !gotSize) {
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
    NSArray *raw = (__bridge_transfer NSArray *)actionsRef;
    NSMutableArray<NSString *> *out = [NSMutableArray arrayWithCapacity:raw.count];
    for (id item in raw) {
        if ([item isKindOfClass:[NSString class]]) {
            [out addObject:(NSString *)item];
        }
    }
    return out;
}

static void warpin_ax_traverse(
    AXUIElementRef elem,
    NSString *axPath,
    uint32_t depth,
    uint32_t maxDepth,
    uint32_t maxNodes,
    NSMutableArray *nodes,
    bool *truncated
) {
    if (nodes.count >= maxNodes) {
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
        value = warpin_ax_copy_string(elem, kAXValueAttribute);
        if (value != nil && value.length > 256) {
            value = [value substringToIndex:256];
        }
    }

    NSMutableDictionary *node = [NSMutableDictionary dictionary];
    node[@"axPath"] = axPath;
    node[@"role"] = role != nil ? role : @"AXUnknown";
    if (subrole != nil) {
        node[@"subrole"] = subrole;
    }
    if (title != nil) {
        node[@"title"] = title;
    }
    if (label != nil) {
        node[@"label"] = label;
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
    NSArray *children = (__bridge_transfer NSArray *)childrenRef;
    if (children.count == 0) {
        return;
    }

    if (depth >= maxDepth) {
        *truncated = true;
        return;
    }

    for (NSUInteger i = 0; i < children.count; i++) {
        if (nodes.count >= maxNodes) {
            *truncated = true;
            break;
        }
        AXUIElementRef child = (__bridge AXUIElementRef)children[i];
        NSString *childPath = [NSString stringWithFormat:@"%@/%lu", axPath, (unsigned long)i];
        warpin_ax_traverse(child, childPath, depth + 1, maxDepth, maxNodes, nodes, truncated);
    }
}

char *warpin_macos_read_ax_tree_json(
    uint32_t target_pid,
    uint32_t max_depth,
    uint32_t max_nodes,
    char **out_err
) {
    @autoreleasepool {
        AXUIElementRef app = AXUIElementCreateApplication((pid_t)target_pid);
        if (app == NULL) {
            if (out_err != NULL) {
                *out_err = strdup("AXUIElementCreateApplication returned NULL");
            }
            return NULL;
        }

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

        NSArray *windows = (__bridge_transfer NSArray *)windowsRef;
        NSMutableArray *nodes = [NSMutableArray array];
        bool truncated = false;
        NSString *firstTitle = @"";

        for (NSUInteger i = 0; i < windows.count; i++) {
            if (nodes.count >= max_nodes) {
                truncated = true;
                break;
            }
            AXUIElementRef winElem = (__bridge AXUIElementRef)windows[i];
            if (i == 0) {
                NSString *t = warpin_ax_copy_string(winElem, kAXTitleAttribute);
                if (t != nil) {
                    firstTitle = t;
                }
            }
            NSString *rootPath = [NSString stringWithFormat:@"%lu", (unsigned long)i];
            warpin_ax_traverse(winElem, rootPath, 0, max_depth, max_nodes, nodes, &truncated);
        }

        NSDictionary *payload = @{
            @"targetPid": @(target_pid),
            @"windowTitle": firstTitle,
            @"nodes": nodes,
            @"truncated": @(truncated),
        };
        return warpin_json_from_object(payload, out_err);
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

        NSArray *windows = (__bridge_transfer NSArray *)windowsRef;
        NSInteger winIdx = [parts[0] integerValue];
        if (winIdx < 0 || (NSUInteger)winIdx >= windows.count) {
            if (out_err != NULL) {
                *out_err = strdup("ax_path window index out of range");
            }
            return 1;
        }

        AXUIElementRef current = (AXUIElementRef)CFRetain((__bridge AXUIElementRef)windows[(NSUInteger)winIdx]);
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
            NSArray *children = (__bridge_transfer NSArray *)childrenRef;
            NSInteger childIdx = [parts[step] integerValue];
            if (childIdx < 0 || (NSUInteger)childIdx >= children.count) {
                if (out_err != NULL) {
                    *out_err = strdup("ax_path child index out of range");
                }
                return 1;
            }
            current = (AXUIElementRef)CFRetain((__bridge AXUIElementRef)children[(NSUInteger)childIdx]);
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
    }
}
