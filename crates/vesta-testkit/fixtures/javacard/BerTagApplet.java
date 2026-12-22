package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacardx.framework.tlv.BERTag;
import javacardx.framework.tlv.BERTLV;
import javacardx.framework.tlv.ConstructedBERTag;
import javacardx.framework.tlv.PrimitiveBERTag;
import javacardx.framework.tlv.PrimitiveBERTLV;
import javacardx.framework.tlv.ConstructedBERTLV;
import javacardx.framework.tlv.TLVException;

public final class BerTagApplet extends Applet {
    private BERTag savedTag;
    private Object alias;
    private ConstructedBERTLV tree;
    private BERTLV leaf;
    private PrimitiveBERTLV primitive;
    private PrimitiveBERTag primitiveTag;
    private byte[] saved = new byte[4];

    public static void install(byte[] parameters, short offset, byte length) {
        new BerTagApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        short size;
        try {
            if (ins == 0x40 || ins == 0x41) {
                short count = command.setIncomingAndReceive();
                byte[] tag = new byte[count];
                Util.arrayCopyNonAtomic(buffer, command.getOffsetCdata(), tag, (short)0, count);
                if (ins == 0x41) {
                    buffer[0] = (byte)(BERTag.verifyFormat(tag, (short)0) ? 1 : 0);
                    size = 1;
                } else {
                    buffer[0] = BERTag.tagClass(tag, (short)0);
                    buffer[1] = (byte)(BERTag.isConstructed(tag, (short)0) ? 1 : 0);
                    buffer[2] = BERTag.size(tag, (short)0);
                    Util.setShort(buffer, (short)3, BERTag.tagNumber(tag, (short)0));
                    size = 5;
                }
            } else if (ins == 0x42 || ins == 0x43) {
                if (command.setIncomingAndReceive() != 2) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                short number = Util.getShort(buffer, command.getOffsetCdata());
                if (ins == 0x43) JCSystem.beginTransaction();
                size = BERTag.toBytes(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2] != 0,
                        number, saved, (short)0);
                Util.arrayCopyNonAtomic(saved, (short)0, buffer, (short)0, size);
                if (ins == 0x43) JCSystem.abortTransaction();
            } else if (ins == 0x44) {
                size = 4;
                Util.arrayCopyNonAtomic(saved, (short)0, buffer, (short)0, size);
            } else if (ins == 0x47 || ins == 0x48) {
                short count = command.setIncomingAndReceive();
                byte[] tlv = new byte[count];
                Util.arrayCopyNonAtomic(buffer, command.getOffsetCdata(), tlv, (short)0, count);
                if (ins == 0x47) {
                    buffer[0] = (byte)(BERTLV.verifyFormat(tlv, (short)0, count) ? 1 : 0);
                    size = 1;
                } else {
                    short length = BERTLV.getLength(tlv, (short)0);
                    size = BERTLV.getTag(tlv, (short)0, buffer, (short)0);
                    size = Util.setShort(buffer, size, length);
                }
            } else if (ins == 0x49) {
                short count = command.setIncomingAndReceive();
                short off = command.getOffsetCdata();
                // All inputs and the output deliberately share the APDU buffer.
                size = PrimitiveBERTLV.toBytes(buffer, off, buffer, (short)(off + 1),
                        (short)(count - 1), buffer, (short)0);
                short value = PrimitiveBERTLV.getValueOffset(buffer, (short)0);
                size = PrimitiveBERTLV.appendValue(buffer, (short)0, buffer, value, (short)1);
            } else if (ins == 0x4a) {
                short count = command.setIncomingAndReceive();
                short off = command.getOffsetCdata();
                byte[] item = new byte[count];
                Util.arrayCopyNonAtomic(buffer, off, item, (short)0, count);
                buffer[0] = (byte)0xe1;
                buffer[1] = 0;
                size = ConstructedBERTLV.append(item, (short)0, buffer, (short)0);
                size = ConstructedBERTLV.append(item, (short)0, buffer, (short)0);
                short first = ConstructedBERTLV.find(buffer, (short)0, null, (short)0);
                short second = ConstructedBERTLV.findNext(buffer, (short)0, first, item, (short)0);
                Util.setShort(buffer, size, first);
                size = Util.setShort(buffer, (short)(size + 2), second);
            } else if (ins == 0x4b) {
                short count = command.setIncomingAndReceive();
                byte[] data = new byte[count];
                Util.arrayCopyNonAtomic(buffer, command.getOffsetCdata(), data, (short)0, count);
                short pos = ConstructedBERTLV.findNext(data, (short)0, buffer[ISO7816.OFFSET_P1], null, (short)0);
                size = Util.setShort(buffer, (short)0, pos);
            } else if (ins == 0x4c) {
                command.setIncomingAndReceive();
                savedTag = BERTag.getInstance(buffer, command.getOffsetCdata());
                alias = savedTag;
                size = savedTag.toBytes(buffer, (short)0);
            } else if (ins == 0x4d) {
                BERTag tag = savedTag;
                buffer[0] = tag.tagClass();
                buffer[1] = (byte)(tag.isConstructed() ? 1 : 0);
                buffer[2] = tag.size();
                size = Util.setShort(buffer, (short)3, tag.tagNumber());
                buffer[size++] = (byte)(alias == tag ? 1 : 0);
                buffer[size++] = (byte)(tag instanceof ConstructedBERTag ? 1 : 0);
            } else if (ins == 0x4e) {
                ConstructedBERTag tag = new ConstructedBERTag();
                tag.init((byte)2, (short)255);
                byte[] encoded = new byte[3];
                tag.toBytes(encoded, (short)0);
                BERTag copy = BERTag.getInstance(encoded, (short)0);
                Object obj = tag;
                buffer[0] = (byte)(tag.equals(copy) ? 1 : 0);
                buffer[1] = (byte)(obj.equals(tag) ? 1 : 0);
                buffer[2] = (byte)(obj == copy ? 1 : 0);
                buffer[3] = (byte)(tag.equals((BERTag)null) ? 1 : 0);
                buffer[4] = (byte)(obj.equals(this) ? 1 : 0);
                size = 5;
            } else if (ins == 0x4f) {
                if (command.setIncomingAndReceive() == 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                JCSystem.beginTransaction();
                savedTag.init(buffer, command.getOffsetCdata());
                size = savedTag.toBytes(buffer, (short)0);
                JCSystem.abortTransaction();
            } else if (ins == 0x50) {
                PrimitiveBERTag tag = new PrimitiveBERTag();
                if (buffer[ISO7816.OFFSET_P1] != 0) {
                    command.setIncomingAndReceive();
                    tag.init(buffer, command.getOffsetCdata());
                }
                size = tag.toBytes(buffer, (short)0);
            } else if (ins == 0x51) {
                short count = command.setIncomingAndReceive();
                primitive = new PrimitiveBERTLV((short)12);
                primitiveTag = new PrimitiveBERTag();
                primitiveTag.init((byte)2, (short)128);
                size = primitive.init(primitiveTag, buffer, command.getOffsetCdata(), count);
                size = Util.setShort(buffer, (short)0, size);
            } else if (ins == 0x52) {
                BERTLV value = primitive;
                size = value.toBytes(buffer, (short)0);
                size = Util.setShort(buffer, size, value.getLength());
                size = Util.setShort(buffer, size, value.size());
                buffer[size++] = (byte)(value.getTag() == primitiveTag ? 1 : 0);
            } else if (ins == 0x53) {
                short count = command.setIncomingAndReceive();
                JCSystem.beginTransaction();
                primitiveTag.init((byte)1, (short)1);
                primitive.appendValue(buffer, command.getOffsetCdata(), count);
                size = primitive.toBytes(buffer, (short)0);
                JCSystem.abortTransaction();
            } else if (ins == 0x54) {
                short count = command.setIncomingAndReceive();
                primitive.replaceValue(buffer, command.getOffsetCdata(), count);
                size = primitive.getValue(buffer, (short)0);
            } else if (ins == 0x55) {
                short count = command.setIncomingAndReceive();
                BERTLV value = primitive;
                value.init(buffer, command.getOffsetCdata(), count);
                size = value.toBytes(buffer, (short)0);
            } else if (ins == 0x56) {
                PrimitiveBERTLV empty = new PrimitiveBERTLV((short)0);
                size = empty.size();
            } else if (ins == 0x57) {
                short count = command.setIncomingAndReceive();
                tree = (ConstructedBERTLV)BERTLV.getInstance(buffer, command.getOffsetCdata(), count);
                leaf = tree.find(null);
                size = tree.toBytes(buffer, (short)0);
            } else if (ins == 0x58) {
                short count = command.setIncomingAndReceive();
                leaf = BERTLV.getInstance(buffer, command.getOffsetCdata(), count);
                ConstructedBERTag tag = new ConstructedBERTag();
                tag.init((byte)3, (short)1);
                tree = new ConstructedBERTLV((short)1);
                tree.init(tag, leaf);
                tree.append(leaf);
                tag.init((byte)3, (short)2);
                size = tree.toBytes(buffer, (short)0);
            } else if (ins == 0x59) {
                BERTLV other = tree.findNext(leaf.getTag(), leaf, (short)1);
                buffer[0] = (byte)(tree.find(leaf.getTag()) == leaf ? 1 : 0);
                buffer[1] = (byte)(other == leaf ? 1 : 0);
                size = Util.setShort(buffer, (short)2, tree.getLength());
                size = Util.setShort(buffer, size, tree.size());
            } else if (ins == 0x5a) {
                JCSystem.beginTransaction();
                tree.delete(leaf, (short)2);
                size = tree.toBytes(buffer, (short)0);
                JCSystem.abortTransaction();
            } else if (ins == 0x5b) {
                size = tree.append(tree);
            } else if (ins == 0x5c || ins == 0x5d) {
                short count = command.setIncomingAndReceive();
                if (ins == 0x5c) tree.init((ConstructedBERTag)tree.getTag(), buffer, command.getOffsetCdata(), count);
                else tree.init(buffer, command.getOffsetCdata(), count);
                size = tree.toBytes(buffer, (short)0);
            } else if (ins == 0x5e) {
                size = tree.delete(leaf, (short)0);
            } else if (ins == 0x45) {
                BERTag.size(null, (short)0);
                size = 0;
            } else {
                TLVException.throwIt((short)2);
                size = 0;
            }
            command.setOutgoingAndSend((short)0, size);
        } catch (TLVException failure) {
            ISOException.throwIt((short)(0x6a00 | failure.getReason()));
        } catch (ArrayIndexOutOfBoundsException bounds) {
            ISOException.throwIt((short)0x6700);
        } catch (NullPointerException missing) {
            ISOException.throwIt((short)0x6984);
        }
    }
}
