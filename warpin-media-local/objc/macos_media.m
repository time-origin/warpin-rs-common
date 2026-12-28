#import <AVFoundation/AVFoundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <PDFKit/PDFKit.h>
#import <math.h>
#import <stdbool.h>
#import <stddef.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>

typedef struct {
    uint64_t duration_ms;
    uint32_t width;
    uint32_t height;
    double nominal_fps;
    bool has_audio;
    char *video_codec;
    char *audio_codec;
} WarpinMacosVideoProbe;

typedef struct {
    uint64_t duration_ms;
    uint32_t channels;
    uint32_t sample_rate_hz;
    char *codec;
} WarpinMacosAudioProbe;

typedef struct {
    uint32_t page_count;
    double first_page_width_pt;
    double first_page_height_pt;
} WarpinMacosPdfProbe;

typedef struct {
    uint64_t timestamp_ms;
    uint32_t width;
    uint32_t height;
    uint8_t *jpeg_bytes;
    size_t jpeg_len;
} WarpinMacosFrame;

typedef struct {
    uint32_t page_number;
    uint32_t width;
    uint32_t height;
    uint8_t *jpeg_bytes;
    size_t jpeg_len;
} WarpinMacosPdfPage;

static void warpin_set_err(char **out_err, NSString *msg) {
    if (out_err == NULL) return;
    const char *utf8 = [msg UTF8String];
    *out_err = strdup(utf8 != NULL ? utf8 : "unknown macOS media error");
}

static char *warpin_fourcc_to_strdup(FourCharCode code) {
    if (code == 0) return NULL;
    char buf[5];
    buf[0] = (char)((code >> 24) & 0xFF);
    buf[1] = (char)((code >> 16) & 0xFF);
    buf[2] = (char)((code >> 8) & 0xFF);
    buf[3] = (char)(code & 0xFF);
    buf[4] = '\0';
    for (int i = 0; i < 4; i++) {
        if ((unsigned char)buf[i] < 0x20 || (unsigned char)buf[i] > 0x7E) {
            return NULL;
        }
    }
    int end = 4;
    while (end > 0 && buf[end - 1] == ' ') {
        buf[--end] = '\0';
    }
    if (end == 0) return NULL;
    return strdup(buf);
}

static uint8_t *warpin_cgimage_to_jpeg(CGImageRef image, double quality, size_t *out_len) {
    if (image == NULL || out_len == NULL) return NULL;
    *out_len = 0;
    NSMutableData *data = [NSMutableData data];
    CGImageDestinationRef dest = CGImageDestinationCreateWithData(
        (__bridge CFMutableDataRef)data,
        CFSTR("public.jpeg"),
        1,
        NULL
    );
    if (dest == NULL) return NULL;
    NSDictionary *props = @{
        (__bridge NSString *)kCGImageDestinationLossyCompressionQuality: @(quality),
    };
    CGImageDestinationAddImage(dest, image, (__bridge CFDictionaryRef)props);
    BOOL finalized = CGImageDestinationFinalize(dest);
    CFRelease(dest);
    if (!finalized || data.length == 0) return NULL;

    uint8_t *buf = (uint8_t *)malloc(data.length);
    if (buf == NULL) return NULL;
    memcpy(buf, data.bytes, data.length);
    *out_len = (size_t)data.length;
    return buf;
}

void warpin_media_free_string(char *s) {
    free(s);
}

void warpin_media_free_video_probe(WarpinMacosVideoProbe *p) {
    if (p == NULL) return;
    free(p->video_codec);
    p->video_codec = NULL;
    free(p->audio_codec);
    p->audio_codec = NULL;
}

void warpin_media_free_audio_probe(WarpinMacosAudioProbe *p) {
    if (p == NULL) return;
    free(p->codec);
    p->codec = NULL;
}

void warpin_media_free_frames(WarpinMacosFrame *frames, size_t count) {
    if (frames == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(frames[i].jpeg_bytes);
    }
    free(frames);
}

void warpin_media_free_pdf_pages(WarpinMacosPdfPage *pages, size_t count) {
    if (pages == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(pages[i].jpeg_bytes);
    }
    free(pages);
}

bool warpin_macos_probe_video(
    const char *path_utf8,
    WarpinMacosVideoProbe *out_probe,
    char **out_err
) {
    if (path_utf8 == NULL || out_probe == NULL) {
        warpin_set_err(out_err, @"invalid arguments to probe_video");
        return false;
    }
    memset(out_probe, 0, sizeof(*out_probe));

    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:url
                                                options:@{
                                                    AVURLAssetPreferPreciseDurationAndTimingKey: @YES
                                                }];
        NSArray<AVAssetTrack *> *videoTracks = [asset tracksWithMediaType:AVMediaTypeVideo];
        if (videoTracks.count == 0) {
            warpin_set_err(out_err, @"AVFoundation found no video tracks in file");
            return false;
        }

        AVAssetTrack *videoTrack = videoTracks.firstObject;
        Float64 durSec = CMTimeGetSeconds(asset.duration);
        if (!isfinite(durSec) || durSec < 0.0) {
            durSec = CMTimeGetSeconds(videoTrack.timeRange.duration);
        }
        if (!isfinite(durSec) || durSec < 0.0) {
            durSec = 0.0;
        }
        out_probe->duration_ms = (uint64_t)llround(durSec * 1000.0);

        CGSize nat = videoTrack.naturalSize;
        CGRect transformed = CGRectApplyAffineTransform(
            CGRectMake(0, 0, nat.width, nat.height),
            videoTrack.preferredTransform
        );
        out_probe->width = (uint32_t)llround(fabs(transformed.size.width));
        out_probe->height = (uint32_t)llround(fabs(transformed.size.height));
        out_probe->nominal_fps = (double)videoTrack.nominalFrameRate;

        NSArray *vDescs = videoTrack.formatDescriptions;
        if (vDescs.count > 0) {
            CMFormatDescriptionRef desc = (__bridge CMFormatDescriptionRef)vDescs.firstObject;
            out_probe->video_codec = warpin_fourcc_to_strdup(CMFormatDescriptionGetMediaSubType(desc));
        }

        NSArray<AVAssetTrack *> *audioTracks = [asset tracksWithMediaType:AVMediaTypeAudio];
        out_probe->has_audio = audioTracks.count > 0;
        if (audioTracks.count > 0) {
            NSArray *aDescs = audioTracks.firstObject.formatDescriptions;
            if (aDescs.count > 0) {
                CMFormatDescriptionRef adesc = (__bridge CMFormatDescriptionRef)aDescs.firstObject;
                out_probe->audio_codec =
                    warpin_fourcc_to_strdup(CMFormatDescriptionGetMediaSubType(adesc));
            }
        }
        return true;
    }
}

bool warpin_macos_extract_video_frames(
    const char *path_utf8,
    const uint64_t *timestamps_ms,
    size_t timestamp_count,
    uint32_t max_dim,
    WarpinMacosFrame **out_frames,
    size_t *out_count,
    char **out_err
) {
    if (path_utf8 == NULL || timestamps_ms == NULL || timestamp_count == 0 || out_frames == NULL ||
        out_count == NULL) {
        warpin_set_err(out_err, @"invalid arguments to extract_video_frames");
        return false;
    }
    *out_frames = NULL;
    *out_count = 0;

    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:url
                                                options:@{
                                                    AVURLAssetPreferPreciseDurationAndTimingKey: @YES
                                                }];
        if ([asset tracksWithMediaType:AVMediaTypeVideo].count == 0) {
            warpin_set_err(out_err, @"AVFoundation found no video tracks for frame extraction");
            return false;
        }

        AVAssetImageGenerator *gen = [AVAssetImageGenerator assetImageGeneratorWithAsset:asset];
        gen.appliesPreferredTrackTransform = YES;
        gen.requestedTimeToleranceBefore = kCMTimeZero;
        gen.requestedTimeToleranceAfter = kCMTimeZero;
        if (max_dim > 0) {
            gen.maximumSize = CGSizeMake((CGFloat)max_dim, (CGFloat)max_dim);
        }

        WarpinMacosFrame *frames =
            (WarpinMacosFrame *)calloc(timestamp_count, sizeof(WarpinMacosFrame));
        if (frames == NULL) {
            warpin_set_err(out_err, @"out of memory allocating video frames");
            return false;
        }

        size_t produced = 0;
        for (size_t i = 0; i < timestamp_count; i++) {
            @autoreleasepool {
                CMTime reqTime = CMTimeMake((int64_t)timestamps_ms[i], 1000);
                CMTime actualTime = kCMTimeInvalid;
                NSError *err = nil;
                CGImageRef cgImg = [gen copyCGImageAtTime:reqTime actualTime:&actualTime error:&err];
                if (cgImg == NULL) {
                    // Retry with small tolerance if strict zero-tolerance seek fails near EOF.
                    gen.requestedTimeToleranceBefore = CMTimeMake(150, 1000);
                    gen.requestedTimeToleranceAfter = CMTimeMake(150, 1000);
                    err = nil;
                    cgImg = [gen copyCGImageAtTime:reqTime actualTime:&actualTime error:&err];
                    gen.requestedTimeToleranceBefore = kCMTimeZero;
                    gen.requestedTimeToleranceAfter = kCMTimeZero;
                }
                if (cgImg == NULL) {
                    continue;
                }

                size_t jpeg_len = 0;
                uint8_t *jpeg = warpin_cgimage_to_jpeg(cgImg, 0.82, &jpeg_len);
                uint32_t w = (uint32_t)CGImageGetWidth(cgImg);
                uint32_t h = (uint32_t)CGImageGetHeight(cgImg);
                CGImageRelease(cgImg);

                if (jpeg == NULL || jpeg_len == 0) {
                    free(jpeg);
                    continue;
                }

                uint64_t ts = timestamps_ms[i];
                if (CMTIME_IS_NUMERIC(actualTime)) {
                    Float64 sec = CMTimeGetSeconds(actualTime);
                    if (isfinite(sec) && sec >= 0.0) {
                        ts = (uint64_t)llround(sec * 1000.0);
                    }
                }

                frames[produced].timestamp_ms = ts;
                frames[produced].width = w;
                frames[produced].height = h;
                frames[produced].jpeg_bytes = jpeg;
                frames[produced].jpeg_len = jpeg_len;
                produced++;
            }
        }

        if (produced == 0) {
            warpin_media_free_frames(frames, timestamp_count);
            warpin_set_err(out_err, @"AVAssetImageGenerator produced zero video frames");
            return false;
        }

        *out_frames = frames;
        *out_count = produced;
        return true;
    }
}

bool warpin_macos_probe_audio(
    const char *path_utf8,
    WarpinMacosAudioProbe *out_probe,
    char **out_err
) {
    if (path_utf8 == NULL || out_probe == NULL) {
        warpin_set_err(out_err, @"invalid arguments to probe_audio");
        return false;
    }
    memset(out_probe, 0, sizeof(*out_probe));

    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:url
                                                options:@{
                                                    AVURLAssetPreferPreciseDurationAndTimingKey: @YES
                                                }];
        NSArray<AVAssetTrack *> *audioTracks = [asset tracksWithMediaType:AVMediaTypeAudio];
        if (audioTracks.count == 0) {
            warpin_set_err(out_err, @"AVFoundation found no audio tracks in file");
            return false;
        }

        AVAssetTrack *track = audioTracks.firstObject;
        Float64 durSec = CMTimeGetSeconds(asset.duration);
        if (!isfinite(durSec) || durSec < 0.0) {
            durSec = CMTimeGetSeconds(track.timeRange.duration);
        }
        if (!isfinite(durSec) || durSec < 0.0) {
            durSec = 0.0;
        }
        out_probe->duration_ms = (uint64_t)llround(durSec * 1000.0);

        NSArray *descs = track.formatDescriptions;
        if (descs.count > 0) {
            CMFormatDescriptionRef desc = (__bridge CMFormatDescriptionRef)descs.firstObject;
            out_probe->codec = warpin_fourcc_to_strdup(CMFormatDescriptionGetMediaSubType(desc));
            const AudioStreamBasicDescription *asbd =
                CMAudioFormatDescriptionGetStreamBasicDescription(desc);
            if (asbd != NULL) {
                out_probe->channels = (uint32_t)asbd->mChannelsPerFrame;
                out_probe->sample_rate_hz = (uint32_t)llround(asbd->mSampleRate);
            }
        }
        return true;
    }
}

bool warpin_macos_extract_audio_window(
    const char *path_utf8,
    uint64_t start_ms,
    uint64_t end_ms,
    const char *out_m4a_path_utf8,
    char **out_err
) {
    if (path_utf8 == NULL || out_m4a_path_utf8 == NULL || end_ms <= start_ms) {
        warpin_set_err(out_err, @"invalid arguments to extract_audio_window");
        return false;
    }

    @autoreleasepool {
        NSString *inPath = [NSString stringWithUTF8String:path_utf8];
        NSString *outPath = [NSString stringWithUTF8String:out_m4a_path_utf8];
        NSURL *inURL = [NSURL fileURLWithPath:inPath];
        NSURL *outURL = [NSURL fileURLWithPath:outPath];

        [[NSFileManager defaultManager] removeItemAtURL:outURL error:nil];

        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:inURL
                                                options:@{
                                                    AVURLAssetPreferPreciseDurationAndTimingKey: @YES
                                                }];
        if ([asset tracksWithMediaType:AVMediaTypeAudio].count == 0) {
            warpin_set_err(out_err, @"asset contains no audio track to export");
            return false;
        }

        Float64 durSec = CMTimeGetSeconds(asset.duration);
        uint64_t durMs = (isfinite(durSec) && durSec > 0.0) ? (uint64_t)llround(durSec * 1000.0) : 0;
        uint64_t clampedStart = (durMs > 0 && start_ms > durMs) ? durMs : start_ms;
        uint64_t clampedEnd = (durMs > 0 && end_ms > durMs) ? durMs : end_ms;
        if (clampedEnd <= clampedStart) {
            warpin_set_err(out_err, @"requested audio window is outside asset duration");
            return false;
        }

        AVAssetExportSession *session =
            [[AVAssetExportSession alloc] initWithAsset:asset
                                             presetName:AVAssetExportPresetAppleM4A];
        if (session == nil) {
            warpin_set_err(out_err, @"failed to initialize AVAssetExportSession for AppleM4A");
            return false;
        }

        session.outputURL = outURL;
        session.outputFileType = AVFileTypeAppleM4A;
        session.timeRange = CMTimeRangeMake(
            CMTimeMake((int64_t)clampedStart, 1000),
            CMTimeMake((int64_t)(clampedEnd - clampedStart), 1000)
        );

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [session exportAsynchronouslyWithCompletionHandler:^{
            dispatch_semaphore_signal(sem);
        }];

        long waited = dispatch_semaphore_wait(
            sem,
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60ULL * NSEC_PER_SEC))
        );
        if (waited != 0) {
            [session cancelExport];
            warpin_set_err(out_err, @"AVAssetExportSession timed out after 60s");
            return false;
        }

        if (session.status != AVAssetExportSessionStatusCompleted) {
            NSString *detail = session.error.localizedDescription ?: @"export did not complete";
            warpin_set_err(out_err, [NSString stringWithFormat:@"AVAssetExportSession failed: %@", detail]);
            return false;
        }
        return true;
    }
}

bool warpin_macos_probe_pdf(
    const char *path_utf8,
    WarpinMacosPdfProbe *out_probe,
    char **out_err
) {
    if (path_utf8 == NULL || out_probe == NULL) {
        warpin_set_err(out_err, @"invalid arguments to probe_pdf");
        return false;
    }
    memset(out_probe, 0, sizeof(*out_probe));

    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        PDFDocument *doc = [[PDFDocument alloc] initWithURL:url];
        if (doc == nil) {
            warpin_set_err(out_err, @"PDFKit failed to open PDF document");
            return false;
        }
        out_probe->page_count = (uint32_t)doc.pageCount;
        if (doc.pageCount > 0) {
            PDFPage *page = [doc pageAtIndex:0];
            CGRect bounds = [page boundsForBox:kPDFDisplayBoxMediaBox];
            out_probe->first_page_width_pt = (double)bounds.size.width;
            out_probe->first_page_height_pt = (double)bounds.size.height;
        }
        return true;
    }
}

bool warpin_macos_render_pdf_pages(
    const char *path_utf8,
    uint32_t start_page_1idx,
    uint32_t end_page_1idx,
    uint32_t max_dim,
    WarpinMacosPdfPage **out_pages,
    size_t *out_count,
    char **out_err
) {
    if (path_utf8 == NULL || start_page_1idx == 0 || end_page_1idx < start_page_1idx ||
        out_pages == NULL || out_count == NULL) {
        warpin_set_err(out_err, @"invalid arguments to render_pdf_pages");
        return false;
    }
    *out_pages = NULL;
    *out_count = 0;

    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSURL *url = [NSURL fileURLWithPath:path];
        PDFDocument *doc = [[PDFDocument alloc] initWithURL:url];
        if (doc == nil) {
            warpin_set_err(out_err, @"PDFKit failed to open PDF document");
            return false;
        }

        uint32_t total = (uint32_t)doc.pageCount;
        if (total == 0) {
            warpin_set_err(out_err, @"PDF document has zero pages");
            return false;
        }

        uint32_t clampedStart = start_page_1idx > total ? total : start_page_1idx;
        uint32_t clampedEnd = end_page_1idx > total ? total : end_page_1idx;
        size_t pageCount = (size_t)(clampedEnd - clampedStart + 1);
        uint32_t effectiveMaxDim = max_dim > 0 ? max_dim : 1024;

        WarpinMacosPdfPage *pages =
            (WarpinMacosPdfPage *)calloc(pageCount, sizeof(WarpinMacosPdfPage));
        if (pages == NULL) {
            warpin_set_err(out_err, @"out of memory allocating rendered PDF pages");
            return false;
        }

        CGColorSpaceRef colorSpace = CGColorSpaceCreateDeviceRGB();
        if (colorSpace == NULL) {
            free(pages);
            warpin_set_err(out_err, @"failed to create RGB color space");
            return false;
        }

        size_t produced = 0;
        for (uint32_t p = clampedStart; p <= clampedEnd; p++) {
            @autoreleasepool {
                PDFPage *page = [doc pageAtIndex:(NSUInteger)(p - 1)];
                if (page == nil) continue;

                CGRect box = [page boundsForBox:kPDFDisplayBoxMediaBox];
                double maxPt = fmax((double)box.size.width, (double)box.size.height);
                if (!isfinite(maxPt) || maxPt <= 0.0) {
                    box = CGRectMake(0, 0, 612, 792);
                    maxPt = 792.0;
                }
                double scale = (double)effectiveMaxDim / maxPt;
                if (scale > 4.0) scale = 4.0;
                if (scale < 0.1) scale = 0.1;

                size_t pxW = (size_t)fmax(1.0, llround((double)box.size.width * scale));
                size_t pxH = (size_t)fmax(1.0, llround((double)box.size.height * scale));

                CGContextRef ctx = CGBitmapContextCreate(
                    NULL,
                    pxW,
                    pxH,
                    8,
                    0,
                    colorSpace,
                    kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big
                );
                if (ctx == NULL) continue;

                // Solid white background so transparent PDFs never turn black.
                CGContextSetRGBFillColor(ctx, 1.0, 1.0, 1.0, 1.0);
                CGContextFillRect(ctx, CGRectMake(0, 0, (CGFloat)pxW, (CGFloat)pxH));

                CGContextSaveGState(ctx);
                CGContextScaleCTM(ctx, (CGFloat)scale, (CGFloat)scale);
                CGContextTranslateCTM(ctx, -box.origin.x, -box.origin.y);
                [page drawWithBox:kPDFDisplayBoxMediaBox toContext:ctx];
                CGContextRestoreGState(ctx);

                CGImageRef cgImg = CGBitmapContextCreateImage(ctx);
                CGContextRelease(ctx);
                if (cgImg == NULL) continue;

                size_t jpeg_len = 0;
                uint8_t *jpeg = warpin_cgimage_to_jpeg(cgImg, 0.85, &jpeg_len);
                CGImageRelease(cgImg);

                if (jpeg == NULL || jpeg_len == 0) {
                    free(jpeg);
                    continue;
                }

                pages[produced].page_number = p;
                pages[produced].width = (uint32_t)pxW;
                pages[produced].height = (uint32_t)pxH;
                pages[produced].jpeg_bytes = jpeg;
                pages[produced].jpeg_len = jpeg_len;
                produced++;
            }
        }

        CGColorSpaceRelease(colorSpace);

        if (produced == 0) {
            warpin_media_free_pdf_pages(pages, pageCount);
            warpin_set_err(out_err, @"PDFKit produced zero rendered page images");
            return false;
        }

        *out_pages = pages;
        *out_count = produced;
        return true;
    }
}

// ---------------------------------------------------------------------------
// Internal deterministic media fixture generators used by Rust E2E tests.
// ---------------------------------------------------------------------------

bool warpin_macos_synthesize_test_mp4(
    const char *out_path_utf8,
    uint32_t width,
    uint32_t height,
    uint32_t fps,
    uint32_t duration_secs,
    bool include_audio,
    char **out_err
) {
    if (out_path_utf8 == NULL || width == 0 || height == 0 || fps == 0 || duration_secs == 0) {
        warpin_set_err(out_err, @"invalid arguments to synthesize_test_mp4");
        return false;
    }

    @autoreleasepool {
        NSString *outPath = [NSString stringWithUTF8String:out_path_utf8];
        NSURL *outURL = [NSURL fileURLWithPath:outPath];
        [[NSFileManager defaultManager] removeItemAtURL:outURL error:nil];

        NSError *err = nil;
        AVAssetWriter *writer = [AVAssetWriter assetWriterWithURL:outURL
                                                         fileType:AVFileTypeMPEG4
                                                            error:&err];
        if (writer == nil) {
            warpin_set_err(out_err, err.localizedDescription ?: @"AVAssetWriter init failed");
            return false;
        }

        NSDictionary *videoSettings = @{
            AVVideoCodecKey: AVVideoCodecTypeH264,
            AVVideoWidthKey: @(width),
            AVVideoHeightKey: @(height),
        };
        AVAssetWriterInput *videoInput =
            [AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeVideo
                                               outputSettings:videoSettings];
        videoInput.expectsMediaDataInRealTime = NO;

        NSDictionary *bufAttrs = @{
            (NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_32BGRA),
            (NSString *)kCVPixelBufferWidthKey: @(width),
            (NSString *)kCVPixelBufferHeightKey: @(height),
        };
        AVAssetWriterInputPixelBufferAdaptor *adaptor =
            [AVAssetWriterInputPixelBufferAdaptor
                assetWriterInputPixelBufferAdaptorWithAssetWriterInput:videoInput
                                           sourcePixelBufferAttributes:bufAttrs];
        [writer addInput:videoInput];

        AVAssetWriterInput *audioInput = nil;
        if (include_audio) {
            NSDictionary *audioSettings = @{
                AVFormatIDKey: @(kAudioFormatMPEG4AAC),
                AVNumberOfChannelsKey: @1,
                AVSampleRateKey: @44100.0,
                AVEncoderBitRateKey: @64000,
            };
            audioInput = [AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeAudio
                                                            outputSettings:audioSettings];
            audioInput.expectsMediaDataInRealTime = NO;
            [writer addInput:audioInput];
        }

        if (![writer startWriting]) {
            warpin_set_err(out_err, writer.error.localizedDescription ?: @"startWriting failed");
            return false;
        }
        [writer startSessionAtSourceTime:kCMTimeZero];

        const uint32_t totalFrames = fps * duration_secs;
        const uint32_t sampleRate = 44100;
        const uint32_t samplesPerFrame = sampleRate / fps;
        CMAudioFormatDescriptionRef audioFmt = NULL;
        if (audioInput != nil) {
            AudioStreamBasicDescription asbd = {0};
            asbd.mSampleRate = (Float64)sampleRate;
            asbd.mFormatID = kAudioFormatLinearPCM;
            asbd.mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked;
            asbd.mBytesPerPacket = 2;
            asbd.mFramesPerPacket = 1;
            asbd.mBytesPerFrame = 2;
            asbd.mChannelsPerFrame = 1;
            asbd.mBitsPerChannel = 16;
            CMAudioFormatDescriptionCreate(
                kCFAllocatorDefault, &asbd, 0, NULL, 0, NULL, NULL, &audioFmt
            );
        }

        // Interleave video frames and audio samples in lockstep so AVAssetWriter never stalls.
        uint32_t sampleOffset = 0;
        for (uint32_t i = 0; i < totalFrames; i++) {
            int waitTicks = 0;
            while (!videoInput.isReadyForMoreMediaData && waitTicks < 2500) {
                [NSThread sleepForTimeInterval:0.002];
                waitTicks++;
            }
            if (!videoInput.isReadyForMoreMediaData) {
                if (audioFmt != NULL) CFRelease(audioFmt);
                warpin_set_err(out_err, @"videoInput timed out waiting for readiness");
                return false;
            }
            CVPixelBufferRef pb = NULL;
            CVReturn cvr = CVPixelBufferPoolCreatePixelBuffer(NULL, adaptor.pixelBufferPool, &pb);
            if (cvr != kCVReturnSuccess || pb == NULL) {
                if (audioFmt != NULL) CFRelease(audioFmt);
                warpin_set_err(out_err, @"CVPixelBufferPoolCreatePixelBuffer failed");
                return false;
            }
            CVPixelBufferLockBaseAddress(pb, 0);
            uint8_t *base = (uint8_t *)CVPixelBufferGetBaseAddress(pb);
            size_t bpr = CVPixelBufferGetBytesPerRow(pb);
            uint8_t r = (uint8_t)((i * 37) % 255);
            uint8_t g = (uint8_t)((i * 73) % 255);
            uint8_t b = (uint8_t)((i * 113) % 255);
            for (uint32_t y = 0; y < height; y++) {
                uint8_t *row = base + y * bpr;
                for (uint32_t x = 0; x < width; x++) {
                    row[x * 4 + 0] = b;
                    row[x * 4 + 1] = g;
                    row[x * 4 + 2] = r;
                    row[x * 4 + 3] = 255;
                }
            }
            CVPixelBufferUnlockBaseAddress(pb, 0);

            CMTime pts = CMTimeMake((int64_t)i, (int32_t)fps);
            BOOL appended = [adaptor appendPixelBuffer:pb withPresentationTime:pts];
            CVPixelBufferRelease(pb);
            if (!appended) {
                if (audioFmt != NULL) CFRelease(audioFmt);
                warpin_set_err(out_err, writer.error.localizedDescription ?: @"appendPixelBuffer failed");
                return false;
            }

            if (audioInput != nil && audioFmt != NULL) {
                uint32_t remaining = samplesPerFrame;
                while (remaining > 0) {
                    uint32_t n = remaining > 1024 ? 1024 : remaining;
                    size_t byteLen = (size_t)n * 2;
                    int16_t *pcm = (int16_t *)malloc(byteLen);
                    if (pcm == NULL) break;
                    for (uint32_t k = 0; k < n; k++) {
                        double t = (double)(sampleOffset + k) / (double)sampleRate;
                        pcm[k] = (int16_t)(sin(2.0 * M_PI * 440.0 * t) * 12000.0);
                    }
                    CMBlockBufferRef blockBuf = NULL;
                    OSStatus st = CMBlockBufferCreateWithMemoryBlock(
                        kCFAllocatorDefault,
                        pcm,
                        byteLen,
                        kCFAllocatorMalloc,
                        NULL,
                        0,
                        byteLen,
                        0,
                        &blockBuf
                    );
                    if (st != kCMBlockBufferNoErr || blockBuf == NULL) {
                        free(pcm);
                        break;
                    }
                    CMSampleBufferRef sbuf = NULL;
                    CMTime apts = CMTimeMake((int64_t)sampleOffset, (int32_t)sampleRate);
                    st = CMAudioSampleBufferCreateReadyWithPacketDescriptions(
                        kCFAllocatorDefault,
                        blockBuf,
                        audioFmt,
                        (CMItemCount)n,
                        apts,
                        NULL,
                        &sbuf
                    );
                    CFRelease(blockBuf);
                    if (st == noErr && sbuf != NULL) {
                        int aWait = 0;
                        while (!audioInput.isReadyForMoreMediaData && aWait < 2500) {
                            [NSThread sleepForTimeInterval:0.002];
                            aWait++;
                        }
                        if (audioInput.isReadyForMoreMediaData) {
                            [audioInput appendSampleBuffer:sbuf];
                        }
                        CFRelease(sbuf);
                    }
                    sampleOffset += n;
                    remaining -= n;
                }
            }
        }
        [videoInput markAsFinished];
        if (audioInput != nil) {
            [audioInput markAsFinished];
        }
        if (audioFmt != NULL) {
            CFRelease(audioFmt);
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [writer finishWritingWithCompletionHandler:^{
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30ULL * NSEC_PER_SEC)));

        if (writer.status != AVAssetWriterStatusCompleted) {
            warpin_set_err(out_err, writer.error.localizedDescription ?: @"finishWriting failed");
            return false;
        }
        return true;
    }
}

bool warpin_macos_synthesize_test_pdf(
    const char *out_path_utf8,
    uint32_t page_count,
    char **out_err
) {
    if (out_path_utf8 == NULL || page_count == 0) {
        warpin_set_err(out_err, @"invalid arguments to synthesize_test_pdf");
        return false;
    }

    @autoreleasepool {
        NSString *outPath = [NSString stringWithUTF8String:out_path_utf8];
        NSURL *outURL = [NSURL fileURLWithPath:outPath];
        [[NSFileManager defaultManager] removeItemAtURL:outURL error:nil];

        CGRect mediaBox = CGRectMake(0, 0, 612, 792);
        CGContextRef pdfCtx =
            CGPDFContextCreateWithURL((__bridge CFURLRef)outURL, &mediaBox, NULL);
        if (pdfCtx == NULL) {
            warpin_set_err(out_err, @"CGPDFContextCreateWithURL failed");
            return false;
        }

        for (uint32_t i = 0; i < page_count; i++) {
            CGPDFContextBeginPage(pdfCtx, NULL);
            // Draw visible colored geometric shapes (no text layer -> scanned/vector PDF test!)
            CGContextSetRGBFillColor(
                pdfCtx,
                (CGFloat)(((i * 67) % 200) + 30) / 255.0,
                (CGFloat)(((i * 113) % 200) + 30) / 255.0,
                0.75,
                1.0
            );
            CGContextFillRect(pdfCtx, CGRectMake(72, 200 + (CGFloat)(i % 5) * 40.0, 468, 220));
            CGPDFContextEndPage(pdfCtx);
        }

        CGPDFContextClose(pdfCtx);
        CGContextRelease(pdfCtx);
        return true;
    }
}
