package vesta.engineimports;

import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.*;

final class AppMessageDigest extends MessageDigest {
    public byte getAlgorithm() { return 1; }
    public byte getLength() { return 1; }
    public short doFinal(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 1; }
    public void update(byte[] arg0, short arg1, short arg2) {  }
    public void reset() {  }
}

final class AppInitializedMessageDigest extends InitializedMessageDigest {
    public byte getAlgorithm() { return 2; }
    public byte getLength() { return 2; }
    public short doFinal(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 2; }
    public void update(byte[] arg0, short arg1, short arg2) {  }
    public void reset() {  }
    public void setInitialDigest(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4, short arg5) {  }
}

final class AppRandomData extends RandomData {
    public void generateData(byte[] arg0, short arg1, short arg2) {  }
    public short nextBytes(byte[] arg0, short arg1, short arg2) { return 3; }
    public void setSeed(byte[] arg0, short arg1, short arg2) {  }
    public byte getAlgorithm() { return 3; }
}

final class AppSignature extends Signature {
    public void init(Key arg0, byte arg1) {  }
    public void init(Key arg0, byte arg1, byte[] arg2, short arg3, short arg4) {  }
    public void setInitialDigest(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4, short arg5) {  }
    public byte getAlgorithm() { return 4; }
    public byte getMessageDigestAlgorithm() { return 4; }
    public byte getCipherAlgorithm() { return 4; }
    public byte getPaddingAlgorithm() { return 4; }
    public short getLength() { return 4; }
    public void update(byte[] arg0, short arg1, short arg2) {  }
    public short sign(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 4; }
    public short signPreComputedHash(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 4; }
    public boolean verify(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4, short arg5) { return true; }
    public boolean verifyPreComputedHash(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4, short arg5) { return true; }
}

final class AppChecksum extends Checksum {
    public void init(byte[] arg0, short arg1, short arg2) {  }
    public byte getAlgorithm() { return 5; }
    public short doFinal(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 5; }
    public void update(byte[] arg0, short arg1, short arg2) {  }
}

final class AppCipher extends Cipher {
    public void init(Key arg0, byte arg1) {  }
    public void init(Key arg0, byte arg1, byte[] arg2, short arg3, short arg4) {  }
    public byte getAlgorithm() { return 6; }
    public byte getCipherAlgorithm() { return 6; }
    public byte getPaddingAlgorithm() { return 6; }
    public short doFinal(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 6; }
    public short update(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 6; }
}

final class AppAEADCipher extends AEADCipher {
    public void init(Key arg0, byte arg1) {  }
    public void init(Key arg0, byte arg1, byte[] arg2, short arg3, short arg4) {  }
    public byte getAlgorithm() { return 7; }
    public byte getCipherAlgorithm() { return 7; }
    public byte getPaddingAlgorithm() { return 7; }
    public short doFinal(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 7; }
    public short update(byte[] arg0, short arg1, short arg2, byte[] arg3, short arg4) { return 7; }
    public void init(Key arg0, byte arg1, byte[] arg2, short arg3, short arg4, short arg5, short arg6, short arg7) {  }
    public void updateAAD(byte[] arg0, short arg1, short arg2) {  }
    public short retrieveTag(byte[] arg0, short arg1, short arg2) { return 7; }
    public boolean verifyTag(byte[] arg0, short arg1, short arg2, short arg3) { return true; }
}

public final class EngineImports extends Applet {
    private MessageDigest savedDigest;
    private Checksum savedChecksum;
    private RandomData savedRandom;
    public static void install(byte[] p, short o, byte n) {
        new EngineImports().register(p, (short)(o + 1), p[o]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte value = 0;
        switch (apdu.getBuffer()[1]) {
        case 1: {
            savedDigest = new AppMessageDigest();
            MessageDigest engine = savedDigest;
            value = engine.getAlgorithm();
            break;
        }
        case 2: {
            InitializedMessageDigest engine = new AppInitializedMessageDigest();
            value = engine.getAlgorithm();
            break;
        }
        case 3: {
            savedRandom = new AppRandomData();
            RandomData engine = savedRandom;
            value = engine.getAlgorithm();
            break;
        }
        case 4: {
            Signature engine = new AppSignature();
            value = engine.getAlgorithm();
            break;
        }
        case 5: {
            savedChecksum = new AppChecksum();
            Checksum engine = savedChecksum;
            value = engine.getAlgorithm();
            break;
        }
        case 6: {
            Cipher engine = new AppCipher();
            value = engine.getAlgorithm();
            break;
        }
        case 7: {
            AEADCipher engine = new AppAEADCipher();
            value = engine.getAlgorithm();
            break;
        }
        case 8:
            value = (byte)(savedDigest.getAlgorithm() + savedChecksum.getAlgorithm() + savedRandom.getAlgorithm());
            break;
        }
        ISOException.throwIt((short)(0x6200 + value));
    }
}
