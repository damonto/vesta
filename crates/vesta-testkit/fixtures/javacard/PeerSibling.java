package vesta.peerbuffer;

import javacard.framework.*;

public final class PeerSibling extends PeerBase implements PeerValue {
    public static void install(byte[] parameters, short offset, byte length) {
        new PeerSibling().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return this;
    }

    public boolean equals(Object other) { return other == null; }

    public short value() { return 19; }

    public void process(APDU apdu) {}
}
