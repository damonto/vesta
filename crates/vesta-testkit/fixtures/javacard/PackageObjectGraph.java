package vesta.graph;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

class Node {
    short value;
    Node link;
}

public final class PackageObjectGraph extends Applet {
    private static Object[] shared;
    private final Node ownNode = new Node();
    private Node alias;

    public static void install(byte[] data, short offset, byte length) {
        new PackageObjectGraph().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[1]) {
        case 0x40:
            ownNode.value = buffer[2];
            ownNode.link = ownNode;
            break;
        case 0x41:
            Object[] populated = new Object[1];
            populated[0] = ownNode;
            shared = populated;
            break;
        case 0x42:
            shared = new Object[1];
            break;
        case 0x43:
            shared[0] = ownNode;
            break;
        case 0x44:
            alias = (Node)shared[0];
            break;
        case 0x45:
            alias.value = buffer[2];
            break;
        case 0x46:
            JCSystem.beginTransaction();
            alias.value = buffer[2];
            shared[0] = ownNode;
            JCSystem.abortTransaction();
            break;
        case 0x47:
            buffer[0] = (byte)ownNode.value;
            buffer[1] = (byte)alias.value;
            buffer[2] = (byte)(alias == ownNode ? 1 : 0);
            buffer[3] = (byte)(shared[0] == alias && alias.link == alias ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        default:
            ISOException.throwIt((short)0x6d00);
        }
    }
}
