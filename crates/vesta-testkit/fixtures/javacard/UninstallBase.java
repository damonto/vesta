package vesta.demo;

import javacard.framework.Applet;
import javacard.framework.AppletEvent;

class Cleanup implements AppletEvent {
    static byte calls;

    public void uninstall() {
        calls++;
    }
}

final class CountedCleanup extends Cleanup {
    public void uninstall() {
        super.uninstall();
        calls++;
    }
}

public abstract class UninstallBase extends Applet implements AppletEvent {
    private final AppletEvent cleanup = new CountedCleanup();

    public void uninstall() {
        cleanup.uninstall();
    }
}
