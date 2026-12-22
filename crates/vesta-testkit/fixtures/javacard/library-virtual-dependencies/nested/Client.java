package nested.client;
import javacard.framework.*; import nested.reading.Reading; import nested.outer.Outer; import nested.middle.Middle;
final class Child extends Reading { public short value(){return (short)73;} }
public final class Client extends Applet {
    private final Middle middle;
    private final Reading plain, child;
    private Client(){middle=new Middle(); plain=new Reading(); child=new Child();}
    public static void install(byte[] data,short off,byte len){new Client().register(data, (short)(off + 1), data[off]);}
    public void process(APDU apdu){
        if(selectingApplet()) return;
        byte[] buf=apdu.getBuffer();
        Util.setShort(buf,(short)0,Outer.read(middle,plain));
        Util.setShort(buf,(short)2,Outer.read(middle,child));
        apdu.setOutgoingAndSend((short)0,(short)4);
    }
}
