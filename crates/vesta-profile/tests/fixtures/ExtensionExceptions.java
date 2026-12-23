package vesta.extensionexceptions;

import javacard.framework.*;
import javacardx.framework.time.DateTimeException;
import sim.toolkit.ToolkitException;
import sim.access.SIMViewException;
import uicc.access.fileadministration.AdminException;

public final class ExtensionExceptions extends Applet {
    static final class LocalException extends ToolkitException {
        LocalException(short reason) { super(reason); }
        public short getReason() { return (short)(super.getReason() + 1); }
        public void setReason(short reason) { super.setReason((short)(reason + 1)); }
    }

    public static void install(byte[] p, short o, byte n) {
        new ExtensionExceptions().register(p, (short)(o + 1), p[o]);
    }

    public void process(APDU a) {
        if (selectingApplet()) return;
        CardRuntimeException e;
        short reason = (short)(0x6300 + a.getBuffer()[1]);
        if (a.getBuffer()[1] == 5) {
            ToolkitException local = new LocalException((short)0);
            local.setReason((short)(reason - 2));
            ISOException.throwIt(local.getReason());
        }
        switch (a.getBuffer()[1]) {
        case 1: e = new ToolkitException(reason); break;
        case 2: e = new SIMViewException(reason); break;
        case 3: e = new AdminException(reason); break;
        default: e = new DateTimeException(reason); break;
        }
        try { throw e; }
        catch (ToolkitException x) { if (x == e) ISOException.throwIt(x.getReason()); }
        catch (SIMViewException x) { if (x == e) ISOException.throwIt(x.getReason()); }
        catch (AdminException x) { if (x == e) ISOException.throwIt(x.getReason()); }
        catch (DateTimeException x) { if (x == e) ISOException.throwIt(x.getReason()); }
    }
}
