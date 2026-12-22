package vesta.wide;

import javacard.framework.Shareable;

public interface WideCounter extends Shareable {
    int add(int first, short middle, int last);
}
