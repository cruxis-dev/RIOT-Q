package dev.staticriot.riotq.v04;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import dev.staticriot.riotq.RiotQ;
import static dev.staticriot.riotq.v04.ResearchSignature.Profile;

/** Synthetic functional tests, not evidence of cryptographic security. */
public final class V04Test {
    private static int checks;
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    private static byte[] hex(Properties p,String key){return HexFormat.of().parseHex(p.getProperty(key));}
    private static int decreases(int[] a,int[] b){int n=0;for(int i=0;i<a.length;i++)if(b[i]<a[i])n++;return n;}
    private static void reject(Runnable r){try{r.run();}catch(IllegalArgumentException|IllegalStateException e){checks++;return;}throw new AssertionError("expected rejection");}
    public static void main(String[] args)throws Exception{
        // Independent exhaustive enumeration in numeric lexicographic order.
        for(int n=1;n<=5;n++)for(int top=1;top<=4;top++){
            var cs=new ConstantSum(n,top); int total=1;for(int i=0;i<n;i++)total*=top+1;
            int rank=0;
            for(int x=0;x<total;x++){
                int[] digits=new int[n];int rem=x;
                for(int i=n-1;i>=0;i--){digits[i]=rem%(top+1);rem/=top+1;}
                if(Arrays.stream(digits).sum()!=cs.sum)continue;
                var r=BigInteger.valueOf(rank++);
                check(Arrays.equals(digits,cs.encode(r)),"exhaustive unrank");
                check(r.equals(cs.decode(digits)),"exhaustive rank");
            }
            check(cs.capacity().equals(BigInteger.valueOf(rank)),"capacity");
        }
        var central=new ConstantSum(50,255);var group=new ConstantSum(10,255);
        check(central.capacity().compareTo(BigInteger.ONE.shiftLeft(384))>=0,"384-bit capacity");
        check(new ConstantSum(49,255).capacity().compareTo(BigInteger.ONE.shiftLeft(384))<0,"49 chains insufficient");
        check(group.capacity().compareTo(BigInteger.ONE.shiftLeft(64))>=0,"64-bit capacity");
        for(var c:new ConstantSum[]{central,group}){
            reject(()->c.encode(BigInteger.valueOf(-1)));reject(()->c.encode(c.capacity()));
            var max=c.capacity().subtract(BigInteger.ONE);
            check(c.decode(c.encode(max)).equals(max),"last rank");
        }
        var rnd=new Random(404);byte[] zero=new byte[48], max=new byte[48];Arrays.fill(max,(byte)255);
        for(var p:Profile.values()){
            for(byte[] d:new byte[][]{zero,max}){
                int[] a=ResearchSignature.encode(p,d);
                check(Arrays.stream(a).sum()==p.transitionsPerSign(),"boundary sum");
                if(p==Profile.CS384)check(central.decode(a).equals(new BigInteger(1,d)),"boundary rank");
            }
            for(int i=0;i<100;i++){
                byte[] d=new byte[48],e=new byte[48];rnd.nextBytes(d);rnd.nextBytes(e);
                int[] a=ResearchSignature.encode(p,d),b=ResearchSignature.encode(p,e);
                check(Arrays.stream(a).sum()==p.transitionsPerSign(),"constant work");
                check(Arrays.stream(a).allMatch(v->v>=0&&v<=255),"position range");
                check(decreases(a,b)>=p.minimumDirectedDistance() && decreases(b,a)>=p.minimumDirectedDistance(),"directed distance sample");
                if(p==Profile.CS384)check(central.decode(a).equals(new BigInteger(1,d)),"rank roundtrip");
                else{
                    byte[] eval=ResearchSignature.evaluate(d);
                    for(int g=0;g<7;g++)check(group.decode(Arrays.copyOfRange(a,10*g,10*g+10)).equals(new BigInteger(1,Arrays.copyOfRange(eval,8*g,8*g+8))),"group rank roundtrip");
                }
            }
        }
        // Polynomial with roots 1..47, hence exactly nine changed evaluations.
        int[] poly=new int[48];poly[0]=1;
        for(int root=1;root<=47;root++){
            int[] next=new int[48];
            for(int j=0;j<root;j++){next[j]^=ResearchSignature.multiply(poly[j],root);next[j+1]^=poly[j];}
            poly=next;
        }
        byte[] d=new byte[48];for(int i=0;i<48;i++)d[i]=(byte)poly[i];
        int nonzero=0;for(byte b:ResearchSignature.evaluate(d))if(b!=0)nonzero++;
        check(nonzero==9,"tight outer distance");
        int[] a=ResearchSignature.encode(Profile.PG384,zero),b=ResearchSignature.encode(Profile.PG384,d);
        check(decreases(a,b)>=2 && decreases(b,a)>=2,"grouped lower bound on tight outer pair");
        var props=new Properties();try(var in=Files.newInputStream(Path.of("src/test/resources/riotq/v04.properties"))){props.load(in);}
        for(var p:Profile.values()){
            String prefix=p==Profile.CS384?"cs.":"pg.";
            byte[] pk=hex(props,prefix+"public_key"),m=hex(props,prefix+"message"),s=hex(props,prefix+"signature");
            var md=MessageDigest.getInstance("SHA-384");md.update(new byte[]{0x52,0x51,0,4,(byte)p.id,1});md.update(pk,0,32);
            check(Arrays.equals(md.digest(m),hex(props,prefix+"digest")),"independent digest");
            int[] expected=Arrays.stream(props.getProperty(prefix+"positions").split(",")).mapToInt(Integer::parseInt).toArray();
            check(Arrays.equals(expected,ResearchSignature.positions(p,Arrays.copyOf(pk,32),m)),"independent encoding");
            check(ResearchSignature.verify(p,pk,m,s),"independent signature");
            for(int i=0;i<p.chains;i++){byte[] broken=s.clone();broken[i*32]^=1;check(!ResearchSignature.verify(p,pk,m,broken),"chain mutation");}
            for(int i=0;i<64;i++){byte[] broken=pk.clone();broken[i]^=1;check(!ResearchSignature.verify(p,broken,m,s),"key mutation");}
            for(int len:new int[]{0,1,s.length-1,s.length+1})check(!ResearchSignature.verify(p,pk,m,Arrays.copyOf(s,len)),"signature length");
            check(!ResearchSignature.verify(p,Arrays.copyOf(pk,63),m,s),"key length");
            check(!ResearchSignature.verify(p,pk,new byte[0],s),"wrong message");
            check(!ResearchSignature.verify(p,pk,null,s),"null message");
            check(!ResearchSignature.verify(p,pk,m,null),"null sig");
            check(!ResearchSignature.verify(p,null,m,s),"null key");
            var other=p==Profile.CS384?Profile.PG384:Profile.CS384;
            check(!ResearchSignature.verify(other,pk,m,Arrays.copyOf(s,other.signatureBytes())),"profile separation");
            check(!RiotQ.verify(pk,m,Arrays.copyOf(s,RiotQ.SIGNATURE_BYTES)),"legacy separation");
            var key=ResearchSignature.generate(p);byte[] copy=key.publicKey();copy[0]^=1;
            check(!Arrays.equals(copy,key.publicKey()),"defensive copy");
            byte[] empty=new byte[0];var start=new CountDownLatch(1);var accepted=new AtomicInteger();var refused=new AtomicInteger();
            try(var pool=Executors.newFixedThreadPool(4)){
                var jobs=new java.util.ArrayList<Future<?>>();
                for(int i=0;i<4;i++)jobs.add(pool.submit(()->{start.await();byte[] sig;try{sig=key.sign(empty);}catch(IllegalStateException ex){refused.incrementAndGet();return null;}if(!ResearchSignature.verify(p,key.publicKey(),empty,sig))throw new AssertionError("concurrent signature");accepted.incrementAndGet();return null;}));
                start.countDown();for(var job:jobs)job.get();
            }
            check(accepted.get()==1 && refused.get()==3,"one-use concurrent guard");reject(()->key.sign(m));
            System.out.printf("%s: %d signature bytes; %d chain transitions per sign/verify; directed distance >= %d%n",p,p.signatureBytes(),p.transitionsPerSign(),p.minimumDirectedDistance());
        }
        System.out.println("Passed "+checks+" v0.4 checks (not a security proof).");
    }
}
