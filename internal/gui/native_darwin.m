//go:build darwin && !ttyonly

#import <Cocoa/Cocoa.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <stdlib.h>

extern void goMacTrayAction(int action);

@interface RillMacBridge : NSObject
@property (nonatomic, weak) NSWindow *mainWindow;
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenuItem *statusTitleItem;
@property (nonatomic, strong) NSMenuItem *connectItem;
@property (nonatomic, strong) NSMenuItem *sysProxyItem;
@property (nonatomic, strong) NSMenuItem *proxyCopyItem;
@property (nonatomic, assign) BOOL allowActiveReopen;
@end

static RillMacBridge *gBridge = nil;

static NSImage *makeMacTrayIcon(BOOL connected) {
    NSSize size = NSMakeSize(18, 18);
    NSImage *img = [[NSImage alloc] initWithSize:size];
    [img lockFocus];
    [[NSColor blackColor] setStroke];
    [[NSColor blackColor] setFill];
    CGFloat ys[3] = {13.0, 9.0, 5.0};
    for (int i = 0; i < 3; i++) {
        NSBezierPath *wave = [NSBezierPath bezierPath];
        wave.lineWidth = 1.75;
        wave.lineCapStyle = NSLineCapStyleRound;
        CGFloat y = ys[i];
        CGFloat rx = (i == 0 && connected) ? 12.2 : 16.0;
        [wave moveToPoint:NSMakePoint(2.0, y)];
        [wave curveToPoint:NSMakePoint(rx, y)
             controlPoint1:NSMakePoint(5.5, y + 2.2)
             controlPoint2:NSMakePoint(10.5, y - 2.2)];
        [wave stroke];
    }
    if (connected) {
        [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(13.2, 12.2, 4.0, 4.0)] fill];
    }
    [img unlockFocus];
    [img setTemplate:YES];
    return img;
}

static NSImage *cachedMacTrayIcon(BOOL connected) {
    static NSImage *iconOff = nil;
    static NSImage *iconOn = nil;
    if (connected) {
        if (!iconOn) iconOn = makeMacTrayIcon(YES);
        return iconOn;
    }
    if (!iconOff) iconOff = makeMacTrayIcon(NO);
    return iconOff;
}

@implementation RillMacBridge
- (void)onShow:(id)sender { goMacTrayAction(1); }
- (void)onToggleConnect:(id)sender { goMacTrayAction(2); }
- (void)onToggleSysProxy:(id)sender { goMacTrayAction(3); }
- (void)onCopyProxy:(id)sender { goMacTrayAction(4); }
- (void)onQuit:(id)sender { goMacTrayAction(5); }
- (void)onAppBecameActive:(NSNotification *)n {
    if (!self.allowActiveReopen) return;
    if (self.mainWindow) {
        if (![self.mainWindow isVisible]) {
            [self.mainWindow makeKeyAndOrderFront:nil];
        }
    } else {
        goMacTrayAction(1);
    }
}
@end

void macAttachView(uintptr_t nsViewPtr) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) gBridge = [[RillMacBridge alloc] init];
        NSView *v = (__bridge NSView *)(void *)nsViewPtr;
        if (v && v.window) {
            gBridge.mainWindow = v.window;
        }
        NSImage *appIcon = [NSImage imageNamed:@"AppIcon"];
        if (!appIcon) {
            NSString *icnsPath = [[NSBundle mainBundle] pathForResource:@"AppIcon" ofType:@"icns"];
            if (icnsPath) appIcon = [[NSImage alloc] initWithContentsOfFile:icnsPath];
        }
        if (appIcon) {
            [NSApp setApplicationIconImage:appIcon];
        }
    });
}

void macDetachView(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBridge) {
            gBridge.mainWindow = nil;
        }
    });
}

void macSetupTray(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) gBridge = [[RillMacBridge alloc] init];
        if (gBridge.statusItem) return;

        [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                 selector:@selector(onAppBecameActive:)
                                                     name:NSApplicationDidBecomeActiveNotification
                                                   object:nil];

        NSStatusItem *item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
        item.button.image = cachedMacTrayIcon(NO);
        item.button.toolTip = @"Rill";

        NSMenu *menu = [[NSMenu alloc] init];
        NSMenuItem *st = [[NSMenuItem alloc] initWithTitle:@"未连接" action:nil keyEquivalent:@""];
        st.enabled = NO;
        [menu addItem:st];
        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *show = [[NSMenuItem alloc] initWithTitle:@"显示主窗口" action:@selector(onShow:) keyEquivalent:@""];
        show.target = gBridge;
        [menu addItem:show];

        NSMenuItem *conn = [[NSMenuItem alloc] initWithTitle:@"连接" action:@selector(onToggleConnect:) keyEquivalent:@""];
        conn.target = gBridge;
        [menu addItem:conn];

        NSMenuItem *sp = [[NSMenuItem alloc] initWithTitle:@"系统代理" action:@selector(onToggleSysProxy:) keyEquivalent:@""];
        sp.target = gBridge;
        [menu addItem:sp];

        NSMenuItem *cp = [[NSMenuItem alloc] initWithTitle:@"复制代理地址" action:@selector(onCopyProxy:) keyEquivalent:@""];
        cp.target = gBridge;
        [menu addItem:cp];

        [menu addItem:[NSMenuItem separatorItem]];
        NSMenuItem *qt = [[NSMenuItem alloc] initWithTitle:@"退出 Rill" action:@selector(onQuit:) keyEquivalent:@"q"];
        qt.target = gBridge;
        [menu addItem:qt];

        item.menu = menu;
        gBridge.statusItem = item;
        gBridge.statusTitleItem = st;
        gBridge.connectItem = conn;
        gBridge.sysProxyItem = sp;
        gBridge.proxyCopyItem = cp;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (gBridge) gBridge.allowActiveReopen = YES;
        });
    });
}

void macUpdateTray(int connected, int sysProxyOn, const char *nodeC, const char *addrC) {
    @autoreleasepool {
        NSString *node = nodeC ? [NSString stringWithUTF8String:nodeC] : @"";
        NSString *addr = addrC ? [NSString stringWithUTF8String:addrC] : @"127.0.0.1:18780";
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!gBridge || !gBridge.statusItem) return;
            static int lastConn = -1;
            static int lastSP = -1;
            static NSString *lastNode = nil;
            static NSString *lastAddr = nil;
            if (lastConn == connected && lastSP == sysProxyOn &&
                ((lastNode == nil && node == nil) || [lastNode isEqualToString:node]) &&
                ((lastAddr == nil && addr == nil) || [lastAddr isEqualToString:addr])) {
                return;
            }
            lastConn = connected;
            lastSP = sysProxyOn;
            lastNode = [node copy];
            lastAddr = [addr copy];

            gBridge.statusItem.button.image = cachedMacTrayIcon(connected != 0);
            if (connected) {
                gBridge.statusTitleItem.title = node.length > 0 ? [NSString stringWithFormat:@"已连接：%@", node] : @"已连接";
                gBridge.connectItem.title = @"断开连接";
            } else {
                gBridge.statusTitleItem.title = @"未连接";
                gBridge.connectItem.title = @"连接";
            }
            gBridge.sysProxyItem.state = sysProxyOn ? NSControlStateValueOn : NSControlStateValueOff;
            gBridge.sysProxyItem.enabled = (connected || sysProxyOn) ? YES : NO;
            gBridge.proxyCopyItem.title = [NSString stringWithFormat:@"复制代理地址 (%@)", addr];
        });
    }
}

void macRemoveTray(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBridge && gBridge.statusItem) {
            [[NSStatusBar systemStatusBar] removeStatusItem:gBridge.statusItem];
            gBridge.statusItem = nil;
        }
    });
}

void macShowWindow(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBridge && gBridge.mainWindow) {
            [gBridge.mainWindow makeKeyAndOrderFront:nil];
        }
        [NSApp activateIgnoringOtherApps:YES];
    });
}

void macHideWindow(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBridge && gBridge.mainWindow) {
            [gBridge.mainWindow orderOut:nil];
        }
    });
}

void macCopyString(const char *s) {
    if (!s) return;
    @autoreleasepool {
        NSString *str = [NSString stringWithUTF8String:s];
        dispatch_async(dispatch_get_main_queue(), ^{
            NSPasteboard *pb = [NSPasteboard generalPasteboard];
            [pb clearContents];
            [pb setString:str forType:NSPasteboardTypeString];
        });
    }
}

char *macPickJSONFile(const char *initDirC) {
    @autoreleasepool {
        NSString *initDir = initDirC ? [NSString stringWithUTF8String:initDirC] : nil;
        __block NSString *picked = nil;
        dispatch_sync(dispatch_get_main_queue(), ^{
            NSOpenPanel *panel = [NSOpenPanel openPanel];
            panel.title = @"选择 Rill JSON 配置文件";
            panel.prompt = @"选择并应用";
            panel.canChooseFiles = YES;
            panel.canChooseDirectories = NO;
            panel.allowsMultipleSelection = NO;
            panel.showsHiddenFiles = YES;
            panel.allowedContentTypes = @[UTTypeJSON];
            if (initDir.length > 0) {
                BOOL isDir = NO;
                if ([[NSFileManager defaultManager] fileExistsAtPath:initDir isDirectory:&isDir] && isDir) {
                    panel.directoryURL = [NSURL fileURLWithPath:initDir isDirectory:YES];
                }
            }
            [NSApp activateIgnoringOtherApps:YES];
            if ([panel runModal] == NSModalResponseOK && panel.URL) {
                picked = panel.URL.path;
            }
        });
        if (!picked) return NULL;
        return strdup([picked UTF8String]);
    }
}
