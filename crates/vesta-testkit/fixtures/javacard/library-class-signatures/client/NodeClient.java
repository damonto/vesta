package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import vesta.base.Node;
import vesta.base.Tag;

final class Child extends Node {
    public Node choose(Node value) {
        return value == null ? this : super.choose(value);
    }
}

public final class NodeClient extends Applet {
    private Tag tag = new Tag();
    private Node base = new Node();
    private Node saved;
    private Node child = new Child();

    public static void install(byte[] params, short offset, byte length) {
        new NodeClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (apdu.getBuffer()[1] == 0x40)
            saved = Node.identity(child);
        boolean ok = base.write(child, (short)7) == child && Node.read(child) == 7
            && Node.read(base) == 0 && saved == child && Node.tag(tag) == tag && Node.identity(child) == child && Node.identity(null) == null
            && base.choose(child) == child && child.choose(null) == child
            && child.choose(base) == base && child.receiver() == child;
        apdu.getBuffer()[0] = (byte)(ok ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
