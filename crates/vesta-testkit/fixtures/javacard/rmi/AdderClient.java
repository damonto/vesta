import com.sun.javacard.clientlib.CardAccessor;
import com.sun.javacard.rmiclientlib.JCRMIConnect;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.HexFormat;
import javax.smartcardio.*;
import vesta.demo.Adder;

public final class AdderClient {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();

    private interface Transport {
        ResponseAPDU transmit(CommandAPDU command) throws Exception;
    }

    // The Oracle client emits 00 for SELECT and 80 for INVOKE. The JDK only
    // rewrites interindustry class bytes when a logical channel is used.
    static byte[] onChannel(byte[] apdu, int channel) {
        if (channel < 0 || channel > 19) throw new IllegalArgumentException("Invalid channel " + channel);
        byte[] encoded = apdu.clone();
        int channelBits = channel < 4 ? channel : 0x40 | (channel - 4);
        encoded[0] = (byte)(apdu[0] | channelBits);
        return encoded;
    }

    private static void check(int channel, Transport transport) throws Exception {
        CardAccessor accessor = new CardAccessor() {
            public byte[] exchangeAPDU(byte[] command) throws IOException {
                try {
                    command = onChannel(command, channel);
                    System.out.println("> " + HEX.formatHex(command));
                    ResponseAPDU response = transport.transmit(new CommandAPDU(command));
                    System.out.println("< " + HEX.formatHex(response.getBytes()));
                    // Oracle CardAccessor places status before the response payload.
                    byte[] result = new byte[response.getNr() + 2];
                    result[0] = (byte)response.getSW1();
                    result[1] = (byte)response.getSW2();
                    System.arraycopy(response.getData(), 0, result, 2, response.getNr());
                    return result;
                } catch (Exception e) {
                    throw new IOException(e);
                }
            }
            public void closeCard() {}
        };
        JCRMIConnect rmi = new JCRMIConnect(accessor);
        rmi.selectApplet(HEX.parseHex("F0564553540101"), JCRMIConnect.REF_WITH_INTERFACE_NAMES);
        java.rmi.Remote reference = rmi.getInitialReference();
        if (reference instanceof demo.api.Counter counter) {
            short result = counter.again().add((short)-2, (short)7);
            if (result != 5 || ((vesta.demo.Extra)reference).extra() != 42
                    || !java.util.Arrays.equals(counter.echo(new short[]{1, -1}), new short[]{1, -1})) {
                throw new AssertionError("Unexpected imported remote interface result");
            }
            System.out.println("Called both remote interfaces and received the expected array and proxy");
            return;
        }
        if (reference instanceof vesta.𐐀de.𐐀I supplementary) {
            if (supplementary.𐐀plus(Short.MAX_VALUE) != Short.MIN_VALUE) {
                throw new AssertionError("Unexpected supplementary method result");
            }
            System.out.println("Verified supplementary UTF-8 package, interface and method names");
            return;
        }
        if (reference instanceof vesta.étude.Écho écho) {
            if (écho.répond(Short.MAX_VALUE) != Short.MIN_VALUE) {
                throw new AssertionError("Unexpected répond result");
            }
            System.out.println("Verified UTF-8 package, interface and method names");
            return;
        }
        if (reference instanceof vesta.demo.WideAdder wide) {
            if (wide.add(Integer.MAX_VALUE, (short)-2, 0x10003) != 0x80010000
                    || wide.add(Integer.MIN_VALUE, (short)1, 0x7fffffff) != 0) {
                throw new AssertionError("Unexpected 32-bit remote addition result");
            }
            int[] words = {Integer.MIN_VALUE, -1, 0x10002, Integer.MAX_VALUE};
            if (!java.util.Arrays.equals(wide.echo(words), words)
                    || wide.echo((int[])null) != null || wide.echo(new int[0]).length != 0) {
                throw new AssertionError("Unexpected 32-bit remote array");
            }
            System.out.println("Verified signed 32-bit scalars and arrays");
            return;
        }
        Adder adder = (Adder)reference;
        short sum = adder.add((short)-2, (short)7);
        if (sum != 5) throw new AssertionError("Unexpected add(-2,7) result " + sum);
        System.out.println("add(-2,7) = " + sum);
        if (adder.self().add((short)0x7fff, (short)1) != Short.MIN_VALUE) {
            throw new AssertionError("Unexpected result from returned remote reference");
        }
        short[] words = {1, -1};
        if (!java.util.Arrays.equals(adder.echo(words), words)) {
            throw new AssertionError("Unexpected short array");
        }
        try {
            adder.fail();
            throw new AssertionError("Expected RemoteException");
        } catch (java.rmi.RemoteException expected) {
            System.out.println("Received RemoteException");
        }
    }

    public static void main(String[] args) throws Exception {
        if ((args.length == 1 || args.length == 2) && args[0].equals("--stdio")) {
            BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
            check(args.length == 1 ? 0 : Integer.parseInt(args[1]), command -> new ResponseAPDU(HEX.parseHex(input.readLine())));
        } else if (args.length == 2) {
            CardTerminal terminal = TerminalFactory.getDefault().terminals().getTerminal(args[0]);
            if (terminal == null) throw new IllegalArgumentException("Reader unavailable: " + args[0]);
            Card card = terminal.connect(args[1]);
            try {
                CardChannel channel = card.openLogicalChannel();
                try {
                    check(channel.getChannelNumber(), channel::transmit);
                } finally {
                    channel.close();
                }
            } finally {
                card.disconnect(false);
            }
        } else {
            throw new IllegalArgumentException("Use --stdio or READER PROTOCOL");
        }
    }
}
