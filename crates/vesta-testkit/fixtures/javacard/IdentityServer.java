package vesta.peer;

import javacard.framework.*;
import javacardx.framework.string.StringUtil;
import javacardx.framework.tlv.BERTag;
import javacardx.framework.tlv.BERTLV;
import javacardx.security.util.MonotonicCounter;
import javacardx.apdu.util.APDUUtil;
import javacardx.security.SensitiveResult;
import javacardx.framework.time.TimeDuration;
import javacardx.framework.util.ArrayLogic;
import javacardx.framework.math.BigNumber;
import javacardx.framework.math.BCDUtil;

class Reading {
    public short value() { return 1; }
    public short scratch() { return 0; }
}

final class AdjustedReading extends Reading {
    public short value() { return (short)(super.value() + 2); }
    public short scratch() { return (short)new short[1].length; }
}

public final class IdentityServer extends Applet implements PeerIdentity {
    private short saved;
    private short comparisons;
    private static short installations;
    private static short sharedShort;
    private static int sharedInt;
    private final Reading reading = new AdjustedReading();
    private AID allowedClient;
    private final short[] words = { -257, 1 };
    private final byte[] numberTlv = { 0x04, 0x02, 0x34, 0x32 };
    private final BERTag numberTag = BERTag.getInstance(numberTlv, (short)0);
    private final byte[] needle = { 0, 1 };
    private final byte[] sibling = { (byte)0xf0, 0x56, 0x45, 0x53, 0x68, 0x01, 0x02 };
    private final byte[] clientName = { (byte)0xf0, 0x56, 0x45, 0x53, 0x69, 0x01, 0x01 };
    private final byte[] selection = JCSystem.makeTransientByteArray((short)2, JCSystem.CLEAR_ON_DESELECT);
    private final BigNumber amount = new BigNumber((short)2);
    private BigNumber absent;
    private final MonotonicCounter counter = MonotonicCounter.getInstance(
        (short)2, JCSystem.MEMORY_TYPE_PERSISTENT);
    private final MonotonicCounter selectedCounter = MonotonicCounter.getInstance(
        (short)1, JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
    private final OwnerPINx pin = (OwnerPINx)OwnerPINBuilder.buildOwnerPIN(
        (byte)4, (byte)2, OwnerPINBuilder.OWNER_PIN_X);
    private final TimeDuration threshold = TimeDuration.getInstance(
        JCSystem.MEMORY_TYPE_PERSISTENT, (short)-128, TimeDuration.MILLIS);

    private IdentityServer() {
        allowedClient = new AID(clientName, (short)0, (byte)7);
        pin.setTriesRemaining((byte)2);
        amount.init(needle, (short)0, (short)2, BigNumber.FORMAT_HEX);
    }

    public static void install(byte[] params, short offset, byte length) {
        new IdentityServer().register(params, (short)(offset + 1), params[offset]);
        installations++;
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (parameter == 4 && client.partialEquals(clientName, (short)0, (byte)6)) return this;
        if (parameter == 3 && client == JCSystem.lookupAID(sibling, (short)0, (byte)7))
            return installations == 2 ? this : null;
        if (parameter == 2) {
            try {
                SensitiveResult.assertEquals(client);
                return null;
            } catch (SecurityException expected) {}
        }
        if (!allowedClient.equals(client)) return null;
        if (parameter == 1 && !JCSystem.getAID().RIDEquals(client)) return null;
        return this;
    }

    public PeerIdentity echo(PeerIdentity input) { return input; }
    private static boolean same(PeerIdentity left, PeerIdentity right) { return left == right; }

    public boolean equals(Object other) {
        comparisons++;
        return super.equals(other);
    }

    public boolean isSelf(PeerIdentity input) {
        boolean identity = same(input, this);
        short before = comparisons;
        if (equals(input) != identity || comparisons != (short)(before + 1)) ISOException.throwIt((short)0x6f01);
        return identity;
    }
    public Shareable echoShareable(Shareable input) {
        return JCSystem.isTransient(input) == JCSystem.NOT_A_TRANSIENT_OBJECT ? input : null;
    }
    public AID echoAid(AID input) { return input; }
    public void tryUnsupported() {
        saved = 1;
        saved = reading.scratch();
    }

    public short sharedValue(short next, boolean write) {
        if (write) {
            sharedShort = next;
            sharedInt = ((int) next << 16) + next;
        }
        if (sharedInt != ((int) sharedShort << 16) + sharedShort)
            ISOException.throwIt((short)0x6984);
        return sharedShort;
    }

    public short capacityAfterWrite(short next) {
        saved = next;
        return JCSystem.getUnusedCommitCapacity();
    }

    public void checkResult(byte action, Shareable identity) {
        SensitiveResult.assertEquals(identity);
        if (action == 1) {
            allowedClient.RIDEquals(JCSystem.getPreviousContextAID());
        } else if (action == 2) {
            SensitiveResult.reset();
        }
    }

    public short value() { return saved; }
    public short durationWidth() {
        if (!threshold.isNegative() || threshold.getMemoryType() != JCSystem.MEMORY_TYPE_PERSISTENT)
            return -1;
        short comparison = threshold.compareTo((short)-127, TimeDuration.MILLIS);
        SensitiveResult.assertEquals(comparison);
        if (comparison >= 0 || threshold.compareTo(threshold) != 0) return -1;
        SensitiveResult.assertZero();
        return threshold.getByteLength(TimeDuration.MICROS);
    }

    public short resourceSize(short id) {
        try {
            byte[] resourceView = Resources.getResources().getView((short)42, (short)1, (short)2);
            if (!JCSystem.isArrayView(resourceView) || JCSystem.isArrayView(needle)
                    || JCSystem.getAttributes(resourceView) != JCSystem.ATTR_READABLE_VIEW
                    || resourceView.length != 2 || Util.getShort(resourceView, (short)0) != (short)0x6565)
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            return Resources.getResources().getSize(id);
        } catch (java.io.IOException missing) {
            return -1;
        }
    }

    public short inspectCla(byte cla) {
        if (!APDUUtil.isValidCLA(cla)) {
            try {
                ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
            } catch (ISOException invalid) {
                return invalid.getReason();
            }
        }
        short result = APDUUtil.getCLAChannel(cla);
        if (APDUUtil.isCommandChainingCLA(cla)) result |= 0x100;
        if (APDUUtil.isSecureMessagingCLA(cla)) result |= 0x200;
        if (APDUUtil.isISOInterindustryCLA(cla)) result |= 0x400;
        return result;
    }

    public short channels() {
        return (short)((JCSystem.getAssignedChannel() << 8) | APDU.getCLAChannel());
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (apdu.getBuffer()[ISO7816.OFFSET_INS] == 0x42) {
            byte length = (byte)apdu.setIncomingAndReceive();
            AID other = JCSystem.lookupAID(apdu.getBuffer(), ISO7816.OFFSET_CDATA, length);
            if (JCSystem.getAppletShareableInterfaceObject(other, (byte)3) == null)
                ISOException.throwIt((short)0x6984);
        }
        if (!canReadSelection())
            ISOException.throwIt((short)0x6984);
    }

    public boolean canReadSelection() {
        try {
            return Util.getShort(selection, (short)0) == 0;
        } catch (SecurityException unavailable) {
            return false;
        }
    }

    public boolean checksPinAndBcd() {
        if (pin.getTryLimit() != 4 || pin.getTriesRemaining() != 2 || pin.isValidated()
                || BCDUtil.getMaxBytesSupported() != 8
                || !BCDUtil.isBCDFormat(needle, (short)0, (short)2)
                || BCDUtil.isBCDFormat(sibling, (short)0, (short)1)) return false;
        try {
            BCDUtil.isBCDFormat(selection, (short)0, (short)1);
            return false;
        } catch (SecurityException expected) {
            return true;
        }
    }

    private boolean checksEncoding() {
        if (numberTag.size() != 1 || numberTag.tagNumber() != 4
                || numberTag.tagClass() != 0 || numberTag.isConstructed()
                || !numberTag.equals(numberTag) || numberTag.equals(null)
                || !BERTag.verifyFormat(numberTlv, (short)0)
                || BERTag.tagNumber(numberTlv, (short)0) != 4
                || BERTLV.getLength(numberTlv, (short)0) != 2
                || StringUtil.parseShortInteger(numberTlv, (short)2, (short)2) != 42
                || StringUtil.codePointCount(numberTlv, (short)2, (short)2) != 2) return false;
        try {
            BERTag.size(selection, (short)0);
            return false;
        } catch (SecurityException expected) {}
        try {
            StringUtil.compare(false, numberTlv, (short)2, (short)2, selection, (short)0, (short)1);
            return false;
        } catch (SecurityException expected) {
            return true;
        }
    }

    public boolean checksOwnArrays() {
        if (!allowedClient.equals(clientName, (short)0, (byte)7)
                || !allowedClient.partialEquals(sibling, (short)0, (byte)4)
                || allowedClient.partialEquals(sibling, (short)0, (byte)5)) return false;
        SensitiveResult.assertFalse();
        try {
            allowedClient.partialEquals(selection, (short)0, (byte)1);
            return false;
        } catch (SecurityException expected) {}
        if (!checksEncoding()) return false;
        return ArrayLogic.arrayCompareGeneric(words, (short)0, words, (short)1, (short)1) < 0
                && ArrayLogic.arrayFindGeneric(words, (short)0, needle, (short)0) == 1;
    }

    public boolean seesActiveClient(AID caller) {
        AID registered = JCSystem.lookupAID(clientName, (short)0, (byte)7);
        SensitiveResult.assertEquals(caller);
        return installations == 2 && reading.value() == 3 && registered == caller && JCSystem.isAppletActive(allowedClient)
                && JCSystem.isAppletActive(caller) && !JCSystem.isAppletActive(JCSystem.getAID())
                && JCSystem.getVersion() == (short)0x0300 && JCSystem.isObjectDeletionSupported();
    }

    public short transport(byte query) {
        if (query == 0) return APDU.getProtocol();
        if (query == 1) return APDU.getInBlockSize();
        return APDU.getOutBlockSize();
    }

    private boolean checksCounter() {
        if (counter.getSize() != 2 || counter.getMemoryType() != JCSystem.MEMORY_TYPE_PERSISTENT
                || counter.equalsMax() || counter.compareTo(counter) != 0
                || counter.compareTo(needle, (short)0, (short)2) >= 0) return false;
        SensitiveResult.assertNegative();
        try {
            counter.compareTo(selectedCounter);
            return false;
        } catch (SecurityException expected) {}
        try {
            selectedCounter.getSize();
            return false;
        } catch (SecurityException expected) {}
        try {
            counter.compareTo(selection, (short)0, (short)1);
            return false;
        } catch (SecurityException expected) {
            return true;
        }
    }

    public boolean checksOwnNumber() {
        if (!checksCounter()) return false;
        if (amount.getByteLength(BigNumber.FORMAT_HEX) != 1 || amount.compareTo(amount) != 0)
            return false;
        SensitiveResult.assertZero();
        if (amount.compareTo(needle, (short)0, (short)1, BigNumber.FORMAT_HEX) <= 0)
            return false;
        SensitiveResult.assertPositive();
        try {
            amount.compareTo(absent);
            return false;
        } catch (NullPointerException expected) {}
        try {
            absent.getByteLength(BigNumber.FORMAT_HEX);
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }
}
