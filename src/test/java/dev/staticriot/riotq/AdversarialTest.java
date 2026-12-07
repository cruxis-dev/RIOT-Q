package dev.staticriot.riotq;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** Tests public synthetic vectors. Passing is not a security proof. */
public final class AdversarialTest {
    private static int checks;
    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
        checks++;
    }
    private static byte[] hex(Properties p,String key) {
        return HexFormat.of().parseHex(p.getProperty(key));
    }
    public static void main(String[] args) throws Exception {
        Properties p = new Properties();
        try (var in=Files.newInputStream(Path.of("src/test/resources/riotq/pmcs-v1.properties"))) {p.load(in);}
        byte[] pk=hex(p,"public_key"), m=hex(p,"message"), s=hex(p,"signature");
        var hash=MessageDigest.getInstance("SHA-256");
        hash.update(new byte[]{0x52,0x51,0,1,1}); hash.update(pk,0,32);
        check(Arrays.equals(hash.digest(m),hex(p,"digest")),"digest vector");
        int[] expected=Arrays.stream(p.getProperty("positions").split(",")).mapToInt(Integer::parseInt).toArray();
        check(Arrays.equals(RiotQ.encode(hex(p,"digest")),expected),"encoding vector");
        check(RiotQ.verify(pk,m,s),"independent signature vector");
        for(int i=0;i<80;i++) {
            byte[] broken=s.clone(); broken[i*32]^=1;
            check(!RiotQ.verify(pk,m,broken),"mutation of chain "+i);
        }
        for(int i=0;i<64;i++) {
            byte[] wrong=pk.clone(); wrong[i]^=1;
            check(!RiotQ.verify(wrong,m,s),"mutation of public key "+i);
        }
        for(int size:new int[]{0,1,2559,2561,3000}) check(!RiotQ.verify(pk,m,Arrays.copyOf(s,size)),"bad signature length");
        for(int size:new int[]{0,1,63,65}) check(!RiotQ.verify(Arrays.copyOf(pk,size),m,s),"bad key length");
        check(!RiotQ.verify(pk,null,s),"null message");
        check(!RiotQ.verify(pk,m,null),"null signature");
        check(!RiotQ.verify(pk,new byte[0],s),"wrong message");
        check(RiotQ.verify(pk,hex(p,"reuse_message"),hex(p,"reuse_signature")),"EXPECTED vulnerability under deliberate key reuse");
        var key=RiotQ.generate();
        byte[] keyCopy=key.publicKey(); keyCopy[0]^=1;
        check(!Arrays.equals(keyCopy,key.publicKey()),"public key defensive copy");
        var start=new CountDownLatch(1); var accepted=new AtomicInteger(); var refused=new AtomicInteger();
        byte[] empty=new byte[0];
        try(var pool=Executors.newFixedThreadPool(8)) {
            var jobs=new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for(int i=0;i<8;i++) jobs.add(pool.submit(()->{
                start.await();
                byte[] result;
                try {result=key.sign(empty);} catch(IllegalStateException ex){refused.incrementAndGet();return null;}
                if(!RiotQ.verify(key.publicKey(),empty,result)) throw new AssertionError("concurrent signature invalid");
                accepted.incrementAndGet(); return null;
            }));
            start.countDown(); for(var job:jobs) job.get();
        }
        check(accepted.get()==1 && refused.get()==7,"in-process concurrent key consumption");
        System.out.println("Passed "+checks+" adversarial assertions (includes expected key-reuse vulnerability; not a security proof).");
        System.out.println("Synthetic reuse fixture: "+p.getProperty("reuse_exposures")+" exposures, "+p.getProperty("reuse_attempts")+" target candidates.");
    }
}
