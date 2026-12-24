package vesta.appletcalls;

import javacard.framework.*;

public abstract class CallsBase extends Applet {
    byte calls;

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        calls = (byte)(parameter + 1);
        return super.getShareableInterfaceObject(client, parameter);
    }
}
