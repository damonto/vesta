package vesta.client;

import javacard.framework.*;
import vesta.bridge.Identity;
import vesta.items.Item;
import vesta.items.Named;

final class LocalName implements Named {
    public short value() { return 37; }
}

public final class IdentityClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new IdentityClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (Identity.item(null) != null) ISOException.throwIt((short)0x6f01);
        Item first = new Item();
        Item second = new Item();
        Item[] values = new Item[2];
        values[0] = first;
        values[1] = second;
        Item[] result = Identity.items(values);
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x42) {
            LocalName local = new LocalName();
            Identity holder = new Identity();
            holder.names = Identity.names((short)1);
            holder.named = Identity.name(local);
            holder.names[0] = holder.named;
            buffer[0] = (byte)(holder.names[0] == local ? 1 : 0);
            buffer[1] = (byte)holder.names[0].value();
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            Identity holder = new Identity();
            boolean empty = holder.saved == null && holder.values == null;
            holder.saved = second;
            holder.values = Identity.create((short)2);
            holder.values[1] = holder.saved;
            buffer[0] = (byte)(empty && holder.saved == second ? 1 : 0);
            buffer[1] = (byte)(holder.values[0] == null && holder.values[1] == second ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        buffer[0] = (byte)(first != second && Identity.item(first) == first
            && Identity.item(second) == second && Identity.item(null) == null ? 1 : 0);
        buffer[1] = (byte)(result == values && result[0] == first
            && result[1] == second && Identity.items(null) == null ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
