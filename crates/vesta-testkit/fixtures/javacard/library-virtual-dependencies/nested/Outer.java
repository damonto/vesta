package nested.outer;
import nested.reading.Reading; import nested.middle.Middle; public class Outer { public static short read(Middle middle, Reading input){return (short)(middle.read(input)+1);} }
