package dev.staticriot.riotq.v05;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.concurrent.atomic.AtomicInteger;
import java.security.DigestException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Experimental one-time signatures. Not for real assets, production or wallets. */
public final class SpreadSignature {
    private static final int SALT=32, TOP=255;
    private static final byte[] DOMAIN={0x52,0x51,0,5};
    private static final SpreadEncoding CENTRAL=new SpreadEncoding(50,TOP);
    private static final SpreadEncoding GROUP=new SpreadEncoding(10,TOP);
    private SpreadSignature() {}

    public enum Profile {
        BCS384(1,50,1,32), BPG384(2,70,2,32), BPG384_WIDE(3,70,2,48);
        final int id, chains, distance, block;
        Profile(int id,int chains,int distance,int block){this.id=id;this.chains=chains;this.distance=distance;this.block=block;}
        public int signatureBytes(){return chains*block;}
        public int publicKeyBytes(){return SALT+block;}
        public int transitionsPerSign(){return chains*TOP/2;}
        public int minimumDirectedDistance(){return distance;}
        String chainHash(){return block==32 ? "SHA-256" : "SHA-384";}
    }
    private static MessageDigest hash(String algorithm,Profile p,int tag,byte[] salt) {
        try {
            var md=MessageDigest.getInstance(algorithm);
            md.update(DOMAIN); md.update((byte)p.id); md.update((byte)tag); md.update(salt);
            return md;
        } catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    static int multiply(int a,int b) {
        int r=0;
        for(int i=0;i<8;i++){if((b&1)!=0)r^=a; a<<=1; if((a&256)!=0)a^=0x11d; b>>>=1;}
        return r;
    }
    static byte[] evaluate(byte[] digest) {
        if(digest.length!=48)throw new IllegalArgumentException("digest");
        byte[] eval=new byte[56];
        for(int i=0;i<56;i++){
            int y=0;
            for(int j=47;j>=0;j--)y=multiply(y,i+1)^(digest[j]&255);
            eval[i]=(byte)y;
        }
        return eval;
    }
    static int[] encode(Profile p,byte[] digest) {
        if(digest.length!=48)throw new IllegalArgumentException("digest");
        if(p==Profile.BCS384)return CENTRAL.spread(new BigInteger(1,digest),384);
        byte[] eval=evaluate(digest); int[] out=new int[p.chains];
        for(int g=0;g<7;g++){
            int[] block=GROUP.spread(new BigInteger(1,Arrays.copyOfRange(eval,g*8,g*8+8)),64);
            System.arraycopy(block,0,out,g*10,10);
        }
        return out;
    }
    static int[] positions(Profile p,byte[] salt,byte[] message) {
        return encode(p,hash("SHA-384",p,1,salt).digest(message));
    }
    private static byte[] chain(Profile p,byte[] salt,int i,byte[] start,int from,int to) {
        // Two reusable digest buffers; byte-for-byte identical v0.5 chain format.
        byte[] v=start.clone(), next=new byte[p.block];
        var md=hash(p.chainHash(),p,2,salt);
        try {
            for(int j=from;j<to;j++){
                if(j!=from){md.update(DOMAIN);md.update((byte)p.id);md.update((byte)2);md.update(salt);}
                md.update((byte)i); md.update((byte)j); md.update(v);
                md.digest(next,0,next.length);
                byte[] swap=v;v=next;next=swap;
            }
            Arrays.fill(next,(byte)0);
            return v;
        } catch(DigestException e){Arrays.fill(v,(byte)0);Arrays.fill(next,(byte)0);throw new IllegalStateException(e);}
    }
    public static OneTimeKey generate(Profile p){return new OneTimeKey(Objects.requireNonNull(p),new SecureRandom()::nextBytes);}

    /** Internal research building block: identical seeds recreate identical one-time keys.
     * Never call twice for signing with the same seed/profile. A wallet must reserve the leaf first. */
    public static OneTimeKey deriveForResearch(Profile p,byte[] seed){
        Objects.requireNonNull(p); Objects.requireNonNull(seed);
        if(seed.length!=48)throw new IllegalArgumentException("48-byte seed required");
        byte[] copy=seed.clone();
        try {
            Mac mac=Mac.getInstance("HmacSHA384");
            mac.init(new SecretKeySpec(copy,"HmacSHA384"));
            AtomicInteger counter=new AtomicInteger();
            return new OneTimeKey(p,dest->{
                int i=counter.getAndIncrement();
                mac.update(new byte[]{0x52,0x51,0,7,0x44,(byte)p.id,(byte)(i>>>24),(byte)(i>>>16),(byte)(i>>>8),(byte)i});
                byte[] block=mac.doFinal();
                System.arraycopy(block,0,dest,0,dest.length);Arrays.fill(block,(byte)0);
            });
        }catch(java.security.GeneralSecurityException e){throw new IllegalStateException(e);}
        finally{Arrays.fill(copy,(byte)0);}
    }
    public static final class OneTimeKey {
        private final Profile profile;
        private final byte[] salt=new byte[SALT], publicKey;
        private final byte[][] secrets;
        private boolean used;
        private OneTimeKey(Profile p,Consumer<byte[]> rng){
            profile=p; publicKey=new byte[p.publicKeyBytes()]; secrets=new byte[p.chains][p.block]; rng.accept(salt);
            var root=hash(p.chainHash(),p,3,salt);
            for(int i=0;i<p.chains;i++){
                rng.accept(secrets[i]); byte[] end=chain(p,salt,i,secrets[i],0,TOP);
                root.update(end); Arrays.fill(end,(byte)0);
            }
            System.arraycopy(salt,0,publicKey,0,SALT);
            System.arraycopy(root.digest(),0,publicKey,SALT,p.block);
        }
        public byte[] publicKey(){return publicKey.clone();}
        /** Irreversibly discard this in-memory instance; JVM erasure is best effort. */
        public synchronized void destroy(){used=true;for(byte[] s:secrets)Arrays.fill(s,(byte)0);}
        public synchronized byte[] sign(byte[] message){
            Objects.requireNonNull(message,"message");
            if(used)throw new IllegalStateException("one-time key already consumed");
            used=true;
            try {
                int[] pos=positions(profile,salt,message);
                byte[] sig=new byte[profile.signatureBytes()];
                for(int i=0;i<profile.chains;i++){
                    byte[] v=chain(profile,salt,i,secrets[i],0,pos[i]);
                    System.arraycopy(v,0,sig,i*profile.block,profile.block);Arrays.fill(v,(byte)0);
                }
                return sig;
            } finally {for(byte[] s:secrets)Arrays.fill(s,(byte)0);}
        }
    }
    public static boolean verify(Profile p,byte[] publicKey,byte[] message,byte[] signature){
        if(p==null || publicKey==null || publicKey.length!=p.publicKeyBytes() || message==null || signature==null || signature.length!=p.signatureBytes())return false;
        byte[] pk=publicKey.clone(), sig=signature.clone();
        byte[] salt=Arrays.copyOf(pk,SALT); int[] pos=positions(p,salt,message);
        var root=hash(p.chainHash(),p,3,salt);
        for(int i=0;i<p.chains;i++)root.update(chain(p,salt,i,Arrays.copyOfRange(sig,i*p.block,(i+1)*p.block),pos[i],TOP));
        return MessageDigest.isEqual(root.digest(),Arrays.copyOfRange(pk,SALT,p.publicKeyBytes()));
    }
}
