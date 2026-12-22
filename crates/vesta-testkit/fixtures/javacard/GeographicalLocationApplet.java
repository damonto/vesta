package vesta.position;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.geolocation.*;

public final class GeographicalLocationApplet extends Applet
        implements GeoLocationEventListener, ToolkitInterface {
    private final GeoLocation request;
    private final byte[] result;
    private boolean armed, busy, suspendReport;
    private GeoLocationInfo retained;
    private byte calls, stage;
    private short reason, length;

    private GeographicalLocationApplet(byte[] installData, short installOffset) {
        request = GeoLocationBuilder.buildGeoLocation();
        request.setHorizontalAccuracy((byte)0x81);
        request.setVerticalCoordinate((byte)0x81);
        request.setVelocity((byte)1);
        request.setAcceptedGADShapes((byte)1);
        request.setPreferredNMEASentences((byte)1);
        request.setPreferredMaximumResponseTime((byte)7);
        result = new byte[120];
        register(installData, (short)(installOffset + 1), installData[installOffset]);
    }

    public static void install(byte[] data, short offset, byte length) {
        new GeographicalLocationApplet(data, offset);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return (caller == null && parameter == 1) || (caller != null && parameter == 2) ? this : null;
    }

    private static void moreTime() {
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.init((byte)2, (byte)0, (byte)0x82);
        command.send();
    }

    public void processToolkit(short event) {
        if (busy) {
            busy = false;
            moreTime();
            return;
        }
        if (!armed) return;
        armed = false;
        stage = 1;
        reason = 0;
        try {
            request.performGeoLocationRequest(this);
            stage = 2;
        } catch (GeoLocationException ex) {
            reason = ex.getReason();
            stage = 3;
        }
    }

    private void putInt(short offset, int value) {
        Util.setShort(result, offset, (short)(value >>> 16));
        Util.setShort(result, (short)(offset + 2), (short)value);
    }

    public void processGeoLocationEventListener(GeoLocationInfo info) {
        calls++;
        stage = 4;
        if (suspendReport) {
            suspendReport = false;
            stage = 5;
            moreTime();
            try {
                retained = info;
                stage = 6;
            } catch (SecurityException expected) {
                stage = 7;
            }
        }
        length = info.getResponseBuffer(result, (short)16, (short)100);
        try {
            putInt((short)0, info.getLatitude());
            putInt((short)4, info.getLongitude());
            putInt((short)8, info.getAltitude());
            putInt((short)12, info.getVelocity((byte)0));
        } catch (GeoLocationException ex) {
            reason = ex.getReason();
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        switch (data[1]) {
        case 0x40:
            armed = true;
            return;
        case 0x41:
            data[0] = calls;
            data[1] = stage;
            Util.setShort(data, (short)2, reason);
            Util.setShort(data, (short)4, length);
            apdu.setOutgoingAndSend((short)0, (short)6);
            return;
        case 0x42:
            short n = (short)(16 + length);
            Util.arrayCopyNonAtomic(result, (short)0, data, (short)0, n);
            apdu.setOutgoingAndSend((short)0, n);
            return;
        case 0x43:
            busy = true;
            return;
        case 0x44:
            suspendReport = true;
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
