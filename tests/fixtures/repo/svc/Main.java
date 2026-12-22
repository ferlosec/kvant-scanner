import javax.crypto.Cipher;
class Main {
  static final int SIZE = 2048;
  void run() throws Exception {
    Cipher c = Cipher.getInstance("AES");
    java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA");
    g.initialize(SIZE);
    java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-1");
  }
}
