#import <ApplicationServices/ApplicationServices.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <stdbool.h>

bool warpin_macos_is_accessibility_trusted(void) {
    return AXIsProcessTrusted() ? true : false;
}

bool warpin_macos_request_accessibility_trust(void) {
    const void *keys[] = { kAXTrustedCheckOptionPrompt };
    const void *values[] = { kCFBooleanTrue };
    CFDictionaryRef options = CFDictionaryCreate(
        kCFAllocatorDefault,
        keys,
        values,
        1,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (options == NULL) {
        return AXIsProcessTrusted() ? true : false;
    }
    Boolean trusted = AXIsProcessTrustedWithOptions(options);
    CFRelease(options);
    return trusted ? true : false;
}

bool warpin_macos_preflight_screen_capture(void) {
    return CGPreflightScreenCaptureAccess() ? true : false;
}

bool warpin_macos_request_screen_capture(void) {
    return CGRequestScreenCaptureAccess() ? true : false;
}
