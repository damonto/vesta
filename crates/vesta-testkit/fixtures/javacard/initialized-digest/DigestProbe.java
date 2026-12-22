package vesta.probe;
import javacard.framework.*;
import javacard.security.*;
import javacardx.crypto.*;

public final class DigestProbe extends Applet {
    public static void install(byte[] data, short off, byte len) {
        new DigestProbe().register(data, (short)(off+1), data[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        try {
            if (data[1]==1) {
                InitializedMessageDigest.OneShot d = InitializedMessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
                apdu.setIncomingAndReceive();
                d.setInitialDigest(data,(short)5,(short)32,data,(short)37,(short)1);
                short n=d.doFinal(data,(short)38,(short)1,data,(short)0);
                d.close();
                d.close();
                apdu.setOutgoingAndSend((short)0,n);
            } else if (data[1]==2) {
                AEADCipher a=(AEADCipher)Cipher.getInstance(AEADCipher.ALG_AES_GCM,false);
                a.updateAAD(data,(short)0,(short)0);
            } else if (data[1] == 4) {
                Signature.OneShot sig = Signature.OneShot.open(MessageDigest.ALG_NULL,
                    Signature.SIG_CIPHER_AES_CMAC128, Cipher.PAD_ISO9797_M2);
                data[0] = sig.getAlgorithm();
                sig.close();
                Cipher.OneShot cipher = Cipher.OneShot.open(Cipher.CIPHER_AES_CBC, Cipher.PAD_NOPAD);
                data[1] = cipher.getAlgorithm();
                cipher.close();
                apdu.setOutgoingAndSend((short)0, (short)2);
            } else {
                InitializedMessageDigest.OneShot.open((byte)127);
            }
        } catch (CryptoException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        }
    }
}
