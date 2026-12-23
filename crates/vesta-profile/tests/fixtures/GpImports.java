package vesta.gpimports;

import javacard.framework.*;
import org.globalplatform.*;

public final class GpImports extends Applet implements HTTPReportListener {
    private short report;

    public static void install(byte[] b, short offset, byte length) {
        new GpImports().register(b, (short)(offset + 1), b[offset]);
    }

    public void httpAdministationSessionReport(short result) { report = result; }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        CVM cvm = GPSystem.getCVM((byte)1);
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 1) {
            if (cvm != null && cvm.isActive()) ISOException.throwIt((short)0x6985);
        } else if (buffer[1] == 2) {
            try { cvm.isActive(); } catch (NullPointerException expected) {
                ISOException.throwIt((short)0x6201);
            }
        } else {
            HTTPReportListener listener = this;
            listener.httpAdministationSessionReport((short)0x6202);
            GPSystem first = new GPSystem();
            if (first.equals(first) && !first.equals(new GPSystem())) ISOException.throwIt(report);
        }
    }
}
