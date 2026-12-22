package vesta.demo;

import javacard.framework.Shareable;

interface RegistryProbe extends Shareable {
    short probe(byte action);
}
