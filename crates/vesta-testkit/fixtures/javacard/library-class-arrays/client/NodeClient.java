package vesta.client;

import javacard.framework.*;
import vesta.base.Node;

final class Child extends Node {}

public final class NodeClient extends Applet {
    private Node[] saved;
    private Child child = new Child();
    private Node base = new Node();

    public static void install(byte[] p, short offset, byte length) {
        new NodeClient().register(p, (short)(offset + 1), p[offset]);
    }
    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[1] == 0x40) {
            saved = Node.create((short)2);
            if (saved.length != 2 || saved[1] != null || base.replace(saved, child) != saved)
                ISOException.throwIt((short)0x6f01);
        }
        Child[] narrow = new Child[1];
        base.replace(narrow, child);
        try {
            base.replace(narrow, base);
            ISOException.throwIt((short)0x6f02);
        } catch (ArrayStoreException expected) {}
        if (Node.cast(narrow) != narrow || !Node.matches(saved, narrow) || Node.matches(this, narrow))
            ISOException.throwIt((short)0x6f03);
        try {
            Node.cast(this);
            ISOException.throwIt((short)0x6f04);
        } catch (ClassCastException expected) {}
        buffer[0] = (byte)(Node.first(saved) == child && Node.first(narrow) == child ? 1 : 0);
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
