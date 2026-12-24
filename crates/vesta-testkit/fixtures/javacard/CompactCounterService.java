package vesta.compact;

import javacard.framework.Shareable;

public interface CompactCounterService extends Shareable {
    int add(int delta);
}
