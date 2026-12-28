#import <Cocoa/Cocoa.h>

// Generates a crisp multi-resolution macOS AppIcon.iconset using CoreGraphics.
static void renderIconToPNG(NSString *path, int px, CGFloat marginFrac) {
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:px
                      pixelsHigh:px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    rep.size = NSMakeSize(px, px);

    NSGraphicsContext *ctx = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
    [NSGraphicsContext saveGraphicsState];
    [NSGraphicsContext setCurrentContext:ctx];
    CGContextRef cg = [ctx CGContext];
    CGContextSetAllowsAntialiasing(cg, true);
    CGContextSetShouldAntialias(cg, true);

    CGFloat s = (CGFloat)px;
    CGFloat margin = s * marginFrac;
    CGRect tileRect = CGRectMake(margin, margin, s - margin * 2.0, s - margin * 2.0);
    CGFloat radius = tileRect.size.width * 0.225;

    // Subtle drop shadow under icon tile
    CGContextSaveGState(cg);
    CGContextSetShadowWithColor(cg, CGSizeMake(0, -s * 0.018), s * 0.036,
                                [NSColor colorWithSRGBRed:0 green:0 blue:0 alpha:0.34].CGColor);
    NSBezierPath *tilePath = [NSBezierPath bezierPathWithRoundedRect:tileRect xRadius:radius yRadius:radius];
    [[NSColor colorWithSRGBRed:12.0/255.0 green:18.0/255.0 blue:34.0/255.0 alpha:1.0] setFill];
    [tilePath fill];
    CGContextRestoreGState(cg);

    // Clip to squircle for rich layered background gradient
    CGContextSaveGState(cg);
    [tilePath addClip];

    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    NSArray *bgColors = @[
        (id)[NSColor colorWithSRGBRed:11.0/255.0 green:17.0/255.0 blue:33.0/255.0 alpha:1.0].CGColor,
        (id)[NSColor colorWithSRGBRed:18.0/255.0 green:33.0/255.0 blue:64.0/255.0 alpha:1.0].CGColor,
        (id)[NSColor colorWithSRGBRed:26.0/255.0 green:27.0/255.0 blue:65.0/255.0 alpha:1.0].CGColor,
    ];
    CGFloat bgLocs[3] = {0.0, 0.55, 1.0};
    CGGradientRef bgGrad = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)bgColors, bgLocs);
    CGContextDrawLinearGradient(cg, bgGrad,
                                CGPointMake(CGRectGetMinX(tileRect), CGRectGetMaxY(tileRect)),
                                CGPointMake(CGRectGetMaxX(tileRect), CGRectGetMinY(tileRect)), 0);
    CGGradientRelease(bgGrad);

    // Soft ambient cyan & indigo glows inside the tile
    NSArray *glow1Colors = @[
        (id)[NSColor colorWithSRGBRed:56.0/255.0 green:189.0/255.0 blue:248.0/255.0 alpha:0.36].CGColor,
        (id)[NSColor colorWithSRGBRed:56.0/255.0 green:189.0/255.0 blue:248.0/255.0 alpha:0.0].CGColor,
    ];
    CGGradientRef g1 = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)glow1Colors, NULL);
    CGPoint c1 = CGPointMake(CGRectGetMinX(tileRect) + tileRect.size.width * 0.28,
                             CGRectGetMaxY(tileRect) - tileRect.size.height * 0.26);
    CGContextDrawRadialGradient(cg, g1, c1, 0, c1, tileRect.size.width * 0.62, 0);
    CGGradientRelease(g1);

    NSArray *glow2Colors = @[
        (id)[NSColor colorWithSRGBRed:129.0/255.0 green:140.0/255.0 blue:248.0/255.0 alpha:0.34].CGColor,
        (id)[NSColor colorWithSRGBRed:129.0/255.0 green:140.0/255.0 blue:248.0/255.0 alpha:0.0].CGColor,
    ];
    CGGradientRef g2 = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)glow2Colors, NULL);
    CGPoint c2 = CGPointMake(CGRectGetMaxX(tileRect) - tileRect.size.width * 0.22,
                             CGRectGetMinY(tileRect) + tileRect.size.height * 0.24);
    CGContextDrawRadialGradient(cg, g2, c2, 0, c2, tileRect.size.width * 0.58, 0);
    CGGradientRelease(g2);

    // Three luminous multi-lane flowing ribbons (Rill = parallel high-speed stream lanes)
    CGFloat w = tileRect.size.width;
    CGFloat ox = tileRect.origin.x;
    CGFloat oy = tileRect.origin.y;

    NSArray *ribbonColors = @[
        (id)[NSColor colorWithSRGBRed:125.0/255.0 green:211.0/255.0 blue:252.0/255.0 alpha:1.0].CGColor,
        (id)[NSColor colorWithSRGBRed:56.0/255.0 green:189.0/255.0 blue:248.0/255.0 alpha:1.0].CGColor,
        (id)[NSColor colorWithSRGBRed:129.0/255.0 green:140.0/255.0 blue:248.0/255.0 alpha:1.0].CGColor,
    ];
    CGFloat rLocs[3] = {0.0, 0.48, 1.0};
    CGGradientRef rGrad = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)ribbonColors, rLocs);

    CGFloat yFracs[3] = {0.68, 0.50, 0.32};
    CGFloat widths[3] = {0.095, 0.105, 0.095};
    for (int i = 0; i < 3; i++) {
        CGMutablePathRef p = CGPathCreateMutable();
        CGFloat y = oy + w * yFracs[i];
        CGFloat x0 = ox + w * 0.18;
        CGFloat x1 = ox + w * 0.82;
        CGFloat amp = w * 0.10;
        CGPathMoveToPoint(p, NULL, x0, y);
        CGPathAddCurveToPoint(p, NULL,
                              ox + w * 0.40, y + amp,
                              ox + w * 0.60, y - amp,
                              x1, y);

        CGPathRef stroked = CGPathCreateCopyByStrokingPath(p, NULL, w * widths[i],
                                                           kCGLineCapRound, kCGLineJoinRound, 4.0);
        CGContextSaveGState(cg);
        CGContextSetShadowWithColor(cg, CGSizeMake(0, -w * 0.015), w * 0.035,
                                    [NSColor colorWithSRGBRed:56.0/255.0 green:189.0/255.0 blue:248.0/255.0 alpha:0.42].CGColor);
        CGContextAddPath(cg, stroked);
        CGContextClip(cg);
        CGContextDrawLinearGradient(cg, rGrad, CGPointMake(x0, y + amp), CGPointMake(x1, y - amp),
                                    kCGGradientDrawsBeforeStartLocation | kCGGradientDrawsAfterEndLocation);
        CGContextRestoreGState(cg);

        CGPathRelease(stroked);
        CGPathRelease(p);
    }
    CGGradientRelease(rGrad);

    // Subtle crisp inner glass specular rim
    tilePath.lineWidth = MAX(1.0, s * 0.012);
    [[NSColor colorWithSRGBRed:1 green:1 blue:1 alpha:0.16] setStroke];
    [tilePath stroke];

    CGContextRestoreGState(cg);
    CGColorSpaceRelease(cs);
    [NSGraphicsContext restoreGraphicsState];

    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:path atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "usage: gen_icon <output.iconset> | --win <outdir>\n");
            return 1;
        }
        if (strcmp(argv[1], "--win") == 0 && argc >= 3) {
            NSString *outDir = [NSString stringWithUTF8String:argv[2]];
            [[NSFileManager defaultManager] createDirectoryAtPath:outDir
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:nil];
            int winSizes[] = {16, 24, 32, 48, 64, 256};
            for (int i = 0; i < 6; i++) {
                int px = winSizes[i];
                NSString *name = [NSString stringWithFormat:@"icon_%d.png", px];
                // Tighter 3.5% margin so Windows 16x16 tray & taskbar icons fill cleanly.
                renderIconToPNG([outDir stringByAppendingPathComponent:name], px, 0.035);
            }
            return 0;
        }
        NSString *outDir = [NSString stringWithUTF8String:argv[1]];
        [[NSFileManager defaultManager] createDirectoryAtPath:outDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];

        NSDictionary<NSString *, NSNumber *> *sizes = @{
            @"icon_16x16.png": @16,
            @"icon_16x16@2x.png": @32,
            @"icon_32x32.png": @32,
            @"icon_32x32@2x.png": @64,
            @"icon_128x128.png": @128,
            @"icon_128x128@2x.png": @256,
            @"icon_256x256.png": @256,
            @"icon_256x256@2x.png": @512,
            @"icon_512x512.png": @512,
            @"icon_512x512@2x.png": @1024,
        };
        for (NSString *name in sizes) {
            int px = [sizes[name] intValue];
            renderIconToPNG([outDir stringByAppendingPathComponent:name], px, 0.098);
        }
    }
    return 0;
}
