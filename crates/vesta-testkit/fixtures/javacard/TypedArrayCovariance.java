package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;

interface Item {
    short value();
}

class BaseItem implements Item {
    public short value() { return 7; }
}

final class SmallItem extends BaseItem {
    public short value() { return 42; }
}

class ItemStoreException extends ArrayStoreException {}

public final class TypedArrayCovariance extends Applet {
    private ArrayStoreException saved;
    private final Item[] items;
    private final Object[] alias;

    private TypedArrayCovariance() {
        items = new SmallItem[2];
        alias = items;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new TypedArrayCovariance().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[1] == 0x40) {
            alias[0] = new SmallItem();
            try {
                alias[0] = new BaseItem();
                ISOException.throwIt((short)0x6984);
            } catch (ArrayStoreException expected) {
                alias[1] = null;
            }
        }
        if (buffer[1] == 0x41) {
            try {
                saved = new ItemStoreException();
                throw saved;
            } catch (ArrayStoreException expected) {
                if (!(expected instanceof ItemStoreException)) ISOException.throwIt((short)0x6987);
            }
        }
        if (!(alias instanceof SmallItem[]) || !(alias instanceof BaseItem[])
                || !(alias instanceof Item[]) || alias instanceof Applet[]) {
            ISOException.throwIt((short)0x6985);
        }
        SmallItem[] narrowed = (SmallItem[])alias;
        if (narrowed[0] != items[0] || items[1] != null) {
            ISOException.throwIt((short)0x6986);
        }
        buffer[0] = (byte)items[0].value();
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
