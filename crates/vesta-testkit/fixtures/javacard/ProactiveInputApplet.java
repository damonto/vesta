package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class ProactiveInputApplet extends Applet implements ToolkitInterface {
    private final byte[] text = {(byte)'?', 0};
    private short length;
    private boolean getInkey;
    private short promptLength = -1;
    private final byte[] reply = new byte[8];

    private void readKey(ProactiveHandler command) {
        // Use a non-zero source offset so the FETCH data identifies the slice.
        text[1] = (byte)'K';
        command.initGetInkey((byte)1, (byte)4, text, (short)1, (short)1);
        byte result = command.send();
        ProactiveResponseHandler response = ProactiveResponseHandlerSystem.getTheHandler();
        reply[0] = result;
        short size = response.getAdditionalInformationLength();
        reply[1] = (byte)size;
        reply[2] = (byte)response.copyAdditionalInformation(reply, (short)3, size);
        if (result == 0) {
            reply[4] = (byte)response.getTextStringLength();
            reply[5] = response.getTextStringCodingScheme();
            reply[6] = (byte)response.copyTextString(reply, (short)7);
        }
    }

    public static void install(byte[] args, short offset, byte size) {
        new ProactiveInputApplet().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        if (promptLength >= 0) {
            byte[] prompt = new byte[promptLength];
            prompt[0] = 'A';
            prompt[(short)(promptLength - 1)] = 'Z';
            command.initMoreTime();
            try {
                command.initGetInput((byte)0, (byte)4, prompt, (short)0, promptLength,
                        (short)1, (short)8);
            } catch (ToolkitException e) {
                reply[0] = (byte)e.getReason();
            }
            command.send();
            return;
        }
        if (getInkey) {
            readKey(command);
            return;
        }
        for (short i = 0; i < 253; i++) command.initMoreTime();
        command.initMoreTime();
        command.send();
        command.initGetInput((byte)0, (byte)4, text, (short)0, (short)1, (short)0, (short)1);
        if (command.send() == 0) {
            ProactiveResponseHandler response = ProactiveResponseHandlerSystem.getTheHandler();
            length = response.copyTextString(text, (short)1);
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (apdu.getBuffer()[1] == 0x41) {
            getInkey = true;
            return;
        }
        if (apdu.getBuffer()[1] == 0x43) {
            promptLength = (short)(apdu.getBuffer()[2] & 0xff);
            if (promptLength == 0) ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            return;
        }
        if (apdu.getBuffer()[1] == 0x42) {
            Util.arrayCopyNonAtomic(reply, (short)0, apdu.getBuffer(), (short)0, (short)8);
            apdu.setOutgoingAndSend((short)0, (short)8);
            return;
        }
        if (apdu.getBuffer()[1] != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        apdu.getBuffer()[0] = (byte)length;
        apdu.getBuffer()[1] = text[1];
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
