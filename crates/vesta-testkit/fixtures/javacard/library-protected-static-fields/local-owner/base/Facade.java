package vesta.scopecheck;

class Internal {
    protected static short value;
}

public class Facade {
    private Facade() {}

    public static short increment() {
        return ++Internal.value;
    }
}
