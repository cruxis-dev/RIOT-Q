package dev.staticriot.riotq.v05;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static dev.staticriot.riotq.v05.SpreadSignature.Profile.*;

/** Reproducible mathematical checks and synthetic signatures only. */
public final class V05Test {
    private static int checks;
    private static final BigInteger ONE=BigInteger.ONE;
    private static void check(boolean b,String label){if(!b)throw new AssertionError(label);checks++;}
    private static void reject(Runnable r){boolean bad=false;try{r.run();}catch(IllegalArgumentException e){bad=true;}check(bad,"invalid input");}
    private static void distributions(int n,int bits){
        var e=new SpreadEncoding(n,255); var d=ONE.shiftLeft(bits); var c=e.capacity();
        BigInteger total=BigInteger.ZERO; int oldSupport=0,newSupport=0;
        for(int i=0;i<256;i++){
            BigInteger lo=e.firstBoundary(i), hi=e.firstBoundary(i+1);
            BigInteger old=hi.min(d).subtract(lo.min(d));
            BigInteger actual=e.selectedBelow(hi,bits).subtract(e.selectedBelow(lo,bits));
            if(old.signum()>0)oldSupport++; if(actual.signum()>0)newSupport++;
            check(actual.multiply(c).subtract(hi.subtract(lo).multiply(d)).abs().compareTo(c)<0,"interval discrepancy");
            total=total.add(actual);
        }
        check(total.equals(d),"total");check(newSupport==256,"full first-coordinate support");
        System.out.printf("n=%d, bits=%d: first-coordinate support %d -> %d; exact interval discrepancy < 1 count%n",n,bits,oldSupport,newSupport);
        var rng=new Random(123+n);
        BigInteger prev=BigInteger.valueOf(-1);
        for(var r:List.of(BigInteger.ZERO,ONE,d.shiftRight(1),d.subtract(ONE))){
            var y=e.spreadRank(r,bits);check(y.compareTo(prev)>0,"ordered");prev=y;
            check(e.recover(e.spread(r,bits),bits).equals(r),"edge roundtrip");
        }
        for(int k=0;k<64;k++){
            var r=new BigInteger(bits,rng); var pos=e.spread(r,bits);
            check(Arrays.stream(pos).sum()==n*255/2,"constant sum");check(e.recover(pos,bits).equals(r),"roundtrip");
        }
        reject(()->e.spread(d,bits));reject(()->e.spread(BigInteger.valueOf(-1),bits));
        if(c.compareTo(d)>0){BigInteger unused=BigInteger.ZERO;while(unused.compareTo(c)<0){final BigInteger u=unused;try{e.recover(e.encode(u),bits);unused=unused.add(ONE);}catch(IllegalArgumentException ex){break;}}check(unused.compareTo(c)<0,"unused rank exists");}
    }
    private static void smallExhaustive(){
        for(int n=2;n<=5;n++)for(int top=2;top<=4;top++){
            var e=new SpreadEncoding(n,top);int bits=e.capacity().bitLength()-1;int d=1<<bits;
            BigInteger prev=BigInteger.valueOf(-1);var chosen=new HashSet<BigInteger>();
            for(int r=0;r<d;r++){
                var v=BigInteger.valueOf(r);var y=e.spreadRank(v,bits);check(y.compareTo(prev)>0,"injective");prev=y;chosen.add(y);
                check(e.recover(e.spread(v,bits),bits).equals(v),"toy roundtrip");
            }
            int acc=0;for(int y=0;y<=e.capacity().intValueExact();y++){
                var v=BigInteger.valueOf(y);check(e.selectedBelow(v,bits).intValueExact()==acc,"toy exact counts");if(chosen.contains(v))acc++;
            }
        }
    }
    private static int decreases(int[] a,int[] b){int k=0;for(int i=0;i<a.length;i++)if(b[i]<a[i])k++;return k;}
    private static byte[] hex(Properties p,String k){return HexFormat.of().parseHex(p.getProperty(k));}
    public static void main(String[] args)throws Exception{
        smallExhaustive();distributions(50,384);distributions(10,64);
        var rng=new Random(505);for(int i=0;i<48;i++){
            byte[] a=new byte[48],b=new byte[48];rng.nextBytes(a);rng.nextBytes(b);
            for(var p:SpreadSignature.Profile.values()){
                int[] x=SpreadSignature.encode(p,a),y=SpreadSignature.encode(p,b);
                check(decreases(x,y)>=p.minimumDirectedDistance(),"directed distance");check(decreases(y,x)>=p.minimumDirectedDistance(),"reverse distance");
            }
        }
        // Attain the algebraic 9-evaluation lower bound with a degree-47 polynomial.
        byte[] coeff=new byte[48];coeff[0]=1;int degree=0;
        for(int root=1;root<=47;root++){
            byte[] next=new byte[48];for(int j=0;j<=degree;j++){next[j]^=(byte)SpreadSignature.multiply(coeff[j]&255,root);next[j+1]^=coeff[j];}coeff=next;degree++;
        }
        byte[] ev=SpreadSignature.evaluate(coeff);int zeros=0;for(byte b:ev)if(b==0)zeros++;
        check(zeros==47,"exact polynomial root bound");check(decreases(SpreadSignature.encode(BPG384,new byte[48]),SpreadSignature.encode(BPG384,coeff))>=2,"edge directed distance");
        var props=new Properties();try(var in=Files.newInputStream(Path.of("src/test/resources/riotq/v05.properties"))){props.load(in);}
        var profiles=SpreadSignature.Profile.values();String[] labels={"bcs","bpg","wide"};
        for(int i=0;i<profiles.length;i++){
            var p=profiles[i];String label=labels[i];byte[] msg=hex(props,label+".message"),pk=hex(props,label+".public_key"),sig=hex(props,label+".signature");
            int[] want=Arrays.stream(props.getProperty(label+".positions").split(",")).mapToInt(Integer::parseInt).toArray();
            check(Arrays.equals(want,SpreadSignature.positions(p,Arrays.copyOf(pk,32),msg)),"reference positions");check(Arrays.equals(want,SpreadSignature.encode(p,hex(props,label+".digest"))),"reference digest encoding");
            check(pk.length==p.publicKeyBytes() && sig.length==p.signatureBytes(),"sizes");check(SpreadSignature.verify(p,pk,msg,sig),"reference signature");
            byte[] altered=msg.clone();altered[0]^=1;check(!SpreadSignature.verify(p,pk,altered,sig),"message tamper");
            for(int j:new int[]{0,sig.length/2,sig.length-1}){byte[] t=sig.clone();t[j]^=1;check(!SpreadSignature.verify(p,pk,msg,t),"signature tamper");}
            byte[] t=pk.clone();t[t.length-1]^=1;check(!SpreadSignature.verify(p,t,msg,sig),"root tamper");t=pk.clone();t[0]^=1;check(!SpreadSignature.verify(p,t,msg,sig),"salt tamper");
            check(!SpreadSignature.verify(p,pk,msg,Arrays.copyOf(sig,sig.length-1)),"truncated");check(!SpreadSignature.verify(p,null,msg,sig),"null");check(!SpreadSignature.verify(null,pk,msg,sig),"null profile");
            for(var q:profiles)if(q!=p)check(!SpreadSignature.verify(q,pk,msg,sig),"profile separation");
            if(p!=BPG384_WIDE){var legacy=p==BCS384?dev.staticriot.riotq.v04.ResearchSignature.Profile.CS384:dev.staticriot.riotq.v04.ResearchSignature.Profile.PG384;check(!dev.staticriot.riotq.v04.ResearchSignature.verify(legacy,pk,msg,sig),"v04 separation");}
            var key=SpreadSignature.generate(p);byte[] own=key.publicKey();byte[] ownSig=key.sign(msg);check(SpreadSignature.verify(p,own,msg,ownSig),"generated key");
            boolean refused=false;try{key.sign(msg);}catch(IllegalStateException ex){refused=true;}check(refused,"reuse rejected");
            System.out.printf("%s: %d-byte signature, %d-byte public key, %d transitions%n",p,p.signatureBytes(),p.publicKeyBytes(),p.transitionsPerSign());
        }
        var key=SpreadSignature.generate(BPG384);var ok=new AtomicInteger();var rejected=new AtomicInteger();
        try(var pool=Executors.newFixedThreadPool(4)){
            List<Future<?>> work=new ArrayList<>();for(int i=0;i<8;i++)work.add(pool.submit(()->{try{key.sign("synthetic".getBytes(StandardCharsets.US_ASCII));ok.incrementAndGet();}catch(IllegalStateException ex){rejected.incrementAndGet();}}));for(var f:work)f.get();
        }
        check(ok.get()==1 && rejected.get()==7,"concurrent reuse guard");
        System.out.printf("Passed %d v0.5 checks (not a security proof).%n",checks);
    }
}
