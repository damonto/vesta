package vesta.positionclient;

import javacard.framework.*;
import uicc.toolkit.*;
import uicc.usim.geolocation.*;

public final class GeographicalLocationClient extends Applet implements ToolkitInterface {
    private final GeoLocation request;
    private AID listenerOwner;

    private GeographicalLocationClient(byte[] installData, short installOffset) {
        request = GeoLocationBuilder.buildGeoLocation();
        register(installData, (short)(installOffset + 1), installData[installOffset]);
    }

    public static void install(byte[] data, short offset, byte length) {
        new GeographicalLocationClient(data, offset);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (listenerOwner == null) return;
        GeoLocationEventListener listener = (GeoLocationEventListener)
            JCSystem.getAppletShareableInterfaceObject(listenerOwner, (byte)2);
        listenerOwner = null;
        request.performGeoLocationRequest(listener);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        if (data[ISO7816.OFFSET_INS] != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        byte length = (byte)apdu.setIncomingAndReceive();
        listenerOwner = JCSystem.lookupAID(data, ISO7816.OFFSET_CDATA, length);
        if (listenerOwner == null) ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
    }
}
