package vesta.demo;

import javacard.framework.Shareable;

public interface ExportedCounter extends Shareable {
    short add(short delta);
}
