package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class TimerApplet extends Applet implements ToolkitInterface {
    private byte calls, lastTimer, elapsedSeconds;

    private byte timerCommand, timerId, commandResult, client;

    public static void install(byte[] args, short offset, byte length) {
        new TimerApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD) {
            if (timerId == 0) return;
            byte id = timerId;
            timerId = 0;
            ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
            if (client == 0) {
                command.init((byte)0x27, timerCommand, (byte)0x82);
            } else {
                command.init((byte)0x72, (byte)0, client);
                command.appendTLV((byte)0x81, (byte)7, (short)(0x2700 | timerCommand));
                command.appendTLV((byte)0x82, (short)0x8182);
            }
            command.appendTLV((byte)0xa4, id);
            if (timerCommand == 0)
                command.appendTLV((byte)0xa5, (byte)0, (short)0x0001);
            try {
                commandResult = command.send();
            } catch (ToolkitException e) {
                commandResult = (byte)(0x80 | e.getReason());
            }
            return;
        }
        EnvelopeHandler env = EnvelopeHandlerSystem.getTheHandler();
        if (event != ToolkitConstants.EVENT_TIMER_EXPIRATION || env.getTag() != (byte)0xd7) return;
        env.findTLV(ToolkitConstants.TAG_TIMER_IDENTIFIER, (byte)1);
        lastTimer = env.getValueByte((short)0);
        env.findTLV(ToolkitConstants.TAG_TIMER_VALUE, (byte)1);
        elapsedSeconds = env.getValueByte((short)2);
        calls++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
            case 0x40:
                b[0] = registry.allocateTimer();
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x41:
                registry.releaseTimer(b[2]);
                return;
            case 0x42:
                JCSystem.beginTransaction();
                registry.releaseTimer(b[2]);
                JCSystem.abortTransaction();
                return;
            case 0x43:
                b[0] = calls;
                b[1] = lastTimer;
                b[2] = elapsedSeconds;
                b[3] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_TIMER_EXPIRATION) ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x44:
                timerId = b[2];
                timerCommand = b[3];
                registry.setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
                return;
            case 0x46:
                client = b[2];
                return;
            case 0x45:
                b[0] = commandResult;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
