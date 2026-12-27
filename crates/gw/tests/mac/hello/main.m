// The test app: one small window. With --check it prints the same line and ends without a window.
#import <AppKit/AppKit.h>

NSString *greeting(void);  // From the framework.

// What the helper tool inside the app says.
static NSString *askHelper(void) {
    NSTask *task = [NSTask new];
    task.executableURL = [NSBundle.mainBundle.bundleURL URLByAppendingPathComponent:@"Contents/Helpers/hello-helper"];
    task.standardOutput = [NSPipe pipe];
    if (![task launchAndReturnError:nil]) return @"no helper";
    NSData *said = [[task.standardOutput fileHandleForReading] readDataToEndOfFile];
    [task waitUntilExit];
    return [[NSString alloc] initWithData:said encoding:NSUTF8StringEncoding];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        NSString *line = [NSString stringWithFormat:@"%@, %@", greeting(), askHelper()];
        if (argc > 1 && strcmp(argv[1], "--check") == 0) {
            puts(line.UTF8String);
            return 0;
        }
        NSApplication *app = NSApplication.sharedApplication;
        app.activationPolicy = NSApplicationActivationPolicyRegular;
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 320, 80)
                                                       styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                                                         backing:NSBackingStoreBuffered
                                                           defer:NO];
        window.title = @"Hello";
        NSTextField *label = [NSTextField labelWithString:line];
        label.frame = NSMakeRect(20, 30, 280, 20);
        [window.contentView addSubview:label];
        [window center];
        [window makeKeyAndOrderFront:nil];
        [NSNotificationCenter.defaultCenter addObserverForName:NSWindowWillCloseNotification object:window queue:nil
                                                    usingBlock:^(NSNotification *_) { [app terminate:nil]; }];
        [app activateIgnoringOtherApps:YES];
        [app run];
    }
}
