//go:build darwin && !ttyonly

#import <Cocoa/Cocoa.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <stdatomic.h>
#include <stdlib.h>

extern void goMacTrayAction(int action);
extern void goMacWindowVisible(void);

@interface RillMacBridge : NSObject
@property (nonatomic, weak) NSWindow *mainWindow;
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenuItem *statusTitleItem;
@property (nonatomic, strong) NSMenuItem *connectItem;
@property (nonatomic, strong) NSMenuItem *sysProxyItem;
@property (nonatomic, strong) NSMenuItem *proxyCopyItem;
@property (nonatomic, strong) id<NSObject> bgActivityToken;
@property (nonatomic, assign) BOOL silentStartup;
@property (nonatomic, assign) BOOL allowActiveReopen;
@end

static RillMacBridge *gBridge = nil;
static _Atomic int gWindowDrawable = 0;

static void postSyntheticRunLoopWakeup(void) {
    // AppKit drains its per-event autorelease pool on the next NSEvent in [NSApp run].
    // Posting a benign wakeup event after closing a window ensures closed NSWindow /
    // GioView objects deallocate promptly so DestroyEvent fires without hanging.
    NSEvent *ev = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                     location:NSZeroPoint
                                modifierFlags:0
                                    timestamp:0
                                 windowNumber:0
                                      context:nil
                                      subtype:0
                                        data1:0
                                        data2:0];
    if (ev) {
        [NSApp postEvent:ev atStart:NO];
    }
}

static void refreshWindowDrawableState(NSWindow *win) {
    BOOL drawable = NO;
    if (win && ![NSApp isHidden] && [win isVisible] && ![win isMiniaturized]) {
        drawable = (([win occlusionState] & NSWindowOcclusionStateVisible) != 0);
    }
    int prev = atomic_exchange(&gWindowDrawable, drawable ? 1 : 0);
    if (drawable && prev == 0) {
        goMacWindowVisible();
    }
}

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

- (void)onAppFinishedLaunching:(NSNotification *)n {
    if (self.silentStartup && !self.mainWindow) {
        // Stay out of the Dock when launched silently into the menu bar.
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    }
}

- (void)onAppBecameActive:(NSNotification *)n {
    if (!self.allowActiveReopen) return;
    if (self.mainWindow) {
        if ([self.mainWindow isMiniaturized]) {
            [self.mainWindow deminiaturize:nil];
        }
        if (![self.mainWindow isVisible]) {
            [self.mainWindow makeKeyAndOrderFront:nil];
        }
        refreshWindowDrawableState(self.mainWindow);
    } else if (!self.silentStartup && [NSApp activationPolicy] == NSApplicationActivationPolicyRegular) {
        goMacTrayAction(1);
    }
}

- (void)onAppDidHide:(NSNotification *)n {
    atomic_store(&gWindowDrawable, 0);
}

- (void)onAppDidUnhide:(NSNotification *)n {
    refreshWindowDrawableState(self.mainWindow);
}

- (void)onWindowOcclusionChanged:(NSNotification *)n {
    if (n.object == self.mainWindow) {
        refreshWindowDrawableState(self.mainWindow);
    }
}

- (void)onWindowMiniaturized:(NSNotification *)n {
    if (n.object == self.mainWindow) {
        atomic_store(&gWindowDrawable, 0);
    }
}

- (void)onWindowDeminiaturized:(NSNotification *)n {
    if (n.object == self.mainWindow) {
        refreshWindowDrawableState(self.mainWindow);
    }
}

- (void)onWindowDidBecomeKey:(NSNotification *)n {
    if (n.object == self.mainWindow) {
        refreshWindowDrawableState(self.mainWindow);
    }
}

- (void)onWindowWillClose:(NSNotification *)n {
    NSWindow *win = (NSWindow *)n.object;
    if (win && win == self.mainWindow) {
        [[NSNotificationCenter defaultCenter] removeObserver:self name:NSWindowDidChangeOcclusionStateNotification object:win];
        [[NSNotificationCenter defaultCenter] removeObserver:self name:NSWindowDidMiniaturizeNotification object:win];
        [[NSNotificationCenter defaultCenter] removeObserver:self name:NSWindowDidDeminiaturizeNotification object:win];
        [[NSNotificationCenter defaultCenter] removeObserver:self name:NSWindowDidBecomeKeyNotification object:win];
        [[NSNotificationCenter defaultCenter] removeObserver:self name:NSWindowWillCloseNotification object:win];
        self.mainWindow = nil;
        atomic_store(&gWindowDrawable, 0);
        // Switch to accessory menu-bar mode once no windows are open so WindowServer
        // never flags a zero-window Dock app as unresponsive.
        dispatch_async(dispatch_get_main_queue(), ^{
            if (gBridge && !gBridge.mainWindow) {
                [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
                postSyntheticRunLoopWakeup();
            }
        });
    }
}

- (void)onWorkspaceDidWake:(NSNotification *)n {
    refreshWindowDrawableState(self.mainWindow);
}
@end

int macIsWindowDrawable(void) {
    return atomic_load(&gWindowDrawable);
}

void macSetSilentStartup(int silent) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) gBridge = [[RillMacBridge alloc] init];
        gBridge.silentStartup = (silent != 0);
        if (gBridge.silentStartup && !gBridge.mainWindow) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        }
    });
}

void macPrepareShowWindow(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) gBridge = [[RillMacBridge alloc] init];
        gBridge.silentStartup = NO;
        if ([NSApp activationPolicy] != NSApplicationActivationPolicyRegular) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        }
        [NSApp activateIgnoringOtherApps:YES];
    });
}

void macAttachView(uintptr_t nsViewPtr) {
    if (!nsViewPtr) return;
    // Retain NSView before crossing to the main queue so it cannot be freed in flight.
    CFTypeRef viewRef = CFRetain((CFTypeRef)(void *)nsViewPtr);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            if (!gBridge) gBridge = [[RillMacBridge alloc] init];
            NSView *v = (__bridge NSView *)viewRef;
            NSWindow *win = v ? v.window : nil;
            if (win) {
                NSWindow *prev = gBridge.mainWindow;
                if (prev && prev != win) {
                    [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidChangeOcclusionStateNotification object:prev];
                    [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidMiniaturizeNotification object:prev];
                    [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidDeminiaturizeNotification object:prev];
                    [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidBecomeKeyNotification object:prev];
                    [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowWillCloseNotification object:prev];
                }
                gBridge.mainWindow = win;
                if (prev != win) {
                    [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                             selector:@selector(onWindowOcclusionChanged:)
                                                                 name:NSWindowDidChangeOcclusionStateNotification
                                                               object:win];
                    [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                             selector:@selector(onWindowMiniaturized:)
                                                                 name:NSWindowDidMiniaturizeNotification
                                                               object:win];
                    [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                             selector:@selector(onWindowDeminiaturized:)
                                                                 name:NSWindowDidDeminiaturizeNotification
                                                               object:win];
                    [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                             selector:@selector(onWindowDidBecomeKey:)
                                                                 name:NSWindowDidBecomeKeyNotification
                                                               object:win];
                    [[NSNotificationCenter defaultCenter] addObserver:gBridge
                                                             selector:@selector(onWindowWillClose:)
                                                                 name:NSWindowWillCloseNotification
                                                               object:win];
                }
                if ([NSApp activationPolicy] != NSApplicationActivationPolicyRegular) {
                    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
                }
                refreshWindowDrawableState(win);
            }
            NSImage *appIcon = [NSImage imageNamed:@"AppIcon"];
            if (!appIcon) {
                NSString *icnsPath = [[NSBundle mainBundle] pathForResource:@"AppIcon" ofType:@"icns"];
                if (icnsPath) appIcon = [[NSImage alloc] initWithContentsOfFile:icnsPath];
            }
            if (appIcon) {
                [NSApp setApplicationIconImage:appIcon];
            }
            CFRelease(viewRef);
        }
    });
}

void macDetachView(void) {
    atomic_store(&gWindowDrawable, 0);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBridge) {
            NSWindow *prev = gBridge.mainWindow;
            if (prev) {
                [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidChangeOcclusionStateNotification object:prev];
                [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidMiniaturizeNotification object:prev];
                [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidDeminiaturizeNotification object:prev];
                [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowDidBecomeKeyNotification object:prev];
                [[NSNotificationCenter defaultCenter] removeObserver:gBridge name:NSWindowWillCloseNotification object:prev];
            }
            gBridge.mainWindow = nil;
            [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
            postSyntheticRunLoopWakeup();
        }
    });
}

void macSetupTray(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) gBridge = [[RillMacBridge alloc] init];
        if (gBridge.statusItem) return;

        // Prevent macOS App Nap from suspending timers and proxy sockets when resident
        // in the menu bar with zero visible windows, while still allowing idle system sleep.
        if (!gBridge.bgActivityToken) {
            gBridge.bgActivityToken = [[NSProcessInfo processInfo]
                beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep
                                  reason:@"Rill background proxy tunnel"];
        }

        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        [nc addObserver:gBridge selector:@selector(onAppFinishedLaunching:) name:NSApplicationDidFinishLaunchingNotification object:nil];
        [nc addObserver:gBridge selector:@selector(onAppBecameActive:) name:NSApplicationDidBecomeActiveNotification object:nil];
        [nc addObserver:gBridge selector:@selector(onAppDidHide:) name:NSApplicationDidHideNotification object:nil];
        [nc addObserver:gBridge selector:@selector(onAppDidUnhide:) name:NSApplicationDidUnhideNotification object:nil];
        [[[NSWorkspace sharedWorkspace] notificationCenter] addObserver:gBridge
                                                               selector:@selector(onWorkspaceDidWake:)
                                                                   name:NSWorkspaceDidWakeNotification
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
        if (!gBridge) return;
        [[NSNotificationCenter defaultCenter] removeObserver:gBridge];
        [[[NSWorkspace sharedWorkspace] notificationCenter] removeObserver:gBridge];
        if (gBridge.bgActivityToken) {
            [[NSProcessInfo processInfo] endActivity:gBridge.bgActivityToken];
            gBridge.bgActivityToken = nil;
        }
        if (gBridge.statusItem) {
            [[NSStatusBar systemStatusBar] removeStatusItem:gBridge.statusItem];
            gBridge.statusItem = nil;
        }
    });
}

void macShowWindow(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gBridge) return;
        gBridge.silentStartup = NO;
        if ([NSApp activationPolicy] != NSApplicationActivationPolicyRegular) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        }
        if (gBridge.mainWindow) {
            if ([gBridge.mainWindow isMiniaturized]) {
                [gBridge.mainWindow deminiaturize:nil];
            }
            [gBridge.mainWindow makeKeyAndOrderFront:nil];
            [NSApp activateIgnoringOtherApps:YES];
            refreshWindowDrawableState(gBridge.mainWindow);
        } else {
            // Window closed while Gio DestroyEvent was still settling: request reopen.
            postSyntheticRunLoopWakeup();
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
        void (^openPanelBlock)(void) = ^{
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
        };
        if ([NSThread isMainThread]) {
            openPanelBlock();
        } else {
            dispatch_sync(dispatch_get_main_queue(), openPanelBlock);
        }
        if (!picked) return NULL;
        return strdup([picked UTF8String]);
    }
}
