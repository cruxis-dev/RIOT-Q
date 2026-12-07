package dev.staticriot.riotq.v06;

import dev.staticriot.riotq.RiotQ;
import dev.staticriot.riotq.v04.ResearchSignature;
import dev.staticriot.riotq.v05.SpreadSignature;
import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** Single-thread exploratory benchmark, never use these keys for real assets. */
public final class Benchmark {
    private Benchmark() {}
    interface SigningKey { byte[] sign(byte[] message) throws GeneralSecurityException; }
    interface Verifier { boolean verify(byte[] message, byte[] signature) throws GeneralSecurityException; }
    record FreshKey(int publicBytes, SigningKey signer, Verifier verifier) {}
    interface Factory { FreshKey generate() throws GeneralSecurityException; }
    record Profile(String name, String keyEncoding, String provider, int expectedSignature, Factory factory) {}
    record Sample(String name, int messageBytes, int index, int publicBytes, int signatureBytes,
                  long genNs, long signNs, long verifyNs, long genAlloc, long signAlloc, long verifyAlloc) {}
    static final class Allocation {
        final com.sun.management.ThreadMXBean bean;
        Allocation() {
            com.sun.management.ThreadMXBean available = null;
            try {
                if (ManagementFactory.getThreadMXBean() instanceof com.sun.management.ThreadMXBean b
                        && b.isThreadAllocatedMemorySupported()) {
                    if (!b.isThreadAllocatedMemoryEnabled()) b.setThreadAllocatedMemoryEnabled(true);
                    if (b.isThreadAllocatedMemoryEnabled()) available = b;
                }
            } catch (RuntimeException | LinkageError ignored) { /* optional metric */ }
            bean = available;
        }
        long read() { return bean == null ? -1 : bean.getThreadAllocatedBytes(Thread.currentThread().threadId()); }
    }
    static long delta(long a, long b) { return a < 0 || b < a ? -1 : b - a; }
    static long percentile(long[] values, int p) {
        if (values.length == 0 || p < 1 || p > 100) throw new IllegalArgumentException("percentile");
        long[] sorted = values.clone(); Arrays.sort(sorted);
        return sorted[(int)((p * (long)sorted.length + 99) / 100) - 1];
    }
    static List<Profile> profiles(List<String> skipped) throws GeneralSecurityException {
        List<Profile> all = new ArrayList<>();
        all.add(new Profile("PMCS-v1", "RIOT-Q raw", "JDK SHA-2", RiotQ.SIGNATURE_BYTES, () -> {
            var key = RiotQ.generate(); var pub = key.publicKey();
            return new FreshKey(pub.length, key::sign, (m,s) -> RiotQ.verify(pub,m,s));
        }));
        for (var p : ResearchSignature.Profile.values()) {
            all.add(new Profile(p.name(), "RIOT-Q raw", "JDK SHA-2", p.signatureBytes(), () -> {
                var key = ResearchSignature.generate(p); var pub = key.publicKey();
                return new FreshKey(pub.length,key::sign,(m,s)->ResearchSignature.verify(p,pub,m,s));
            }));
        }
        for (var p : SpreadSignature.Profile.values()) {
            all.add(new Profile(p.name(), "RIOT-Q raw", "JDK SHA-2", p.signatureBytes(), () -> {
                var key = SpreadSignature.generate(p); var pub = key.publicKey();
                return new FreshKey(pub.length,key::sign,(m,s)->SpreadSignature.verify(p,pub,m,s));
            }));
        }
        String[] names = {"Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
        int[] sizes = {64,2420,3309,4627};
        for (int i=0;i<names.length;i++) {
            String name=names[i]; int expected=sizes[i];
            try {
                var kgProvider=KeyPairGenerator.getInstance(name).getProvider();
                var sigProvider=Signature.getInstance(name).getProvider();
                all.add(new Profile(name,"X.509 SPKI",kgProvider.getName()+"/"+sigProvider.getName(),expected,() -> {
                    var pair=KeyPairGenerator.getInstance(name,kgProvider).generateKeyPair();
                    int pubBytes=pair.getPublic().getEncoded().length;
                    return new FreshKey(pubBytes, m -> {
                        var s=Signature.getInstance(name,sigProvider); s.initSign(pair.getPrivate()); s.update(m); return s.sign();
                    }, (m,sig) -> {
                        var s=Signature.getInstance(name,sigProvider); s.initVerify(pair.getPublic()); s.update(m); return s.verify(sig);
                    });
                }));
            } catch (NoSuchAlgorithmException e) {
                if (i==0) throw e;
                skipped.add(name+": unavailable from installed JCA providers");
            }
        }
        return all;
    }
    static byte[] message(int length, int index) {
        if(length<8) throw new IllegalArgumentException("message length < 8");
        byte[] m=new byte[length]; new Random(0x52494f54L+index).nextBytes(m);
        ByteBuffer.wrap(m).putInt(length).putInt(index); return m;
    }
    static Sample sample(Profile p, byte[] m, int i, Allocation a) throws GeneralSecurityException {
        long a0=a.read(), t0=System.nanoTime();
        FreshKey key=p.factory.generate();
        long t1=System.nanoTime(), a1=a.read();
        long a2=a.read(), t2=System.nanoTime();
        byte[] sig=key.signer.sign(m);
        long t3=System.nanoTime(), a3=a.read();
        long a4=a.read(), t4=System.nanoTime();
        boolean ok=key.verifier.verify(m,sig);
        long t5=System.nanoTime(), a5=a.read();
        if(!ok || sig.length!=p.expectedSignature || key.publicBytes<=0) throw new AssertionError("Invalid benchmark result: "+p.name);
        // Every sample creates a new key and signs exactly once, including warmup.
        return new Sample(p.name,m.length,i,key.publicBytes,sig.length,t1-t0,t3-t2,t5-t4,
                delta(a0,a1),delta(a2,a3),delta(a4,a5));
    }
    static void smoke(Profile p) throws GeneralSecurityException {
        byte[] m=message(32,-1); FreshKey k=p.factory.generate(); byte[] sig=k.signer.sign(m);
        if(sig.length!=p.expectedSignature || !k.verifier.verify(m,sig)) throw new AssertionError(p.name+" positive smoke");
        m[0]^=1;
        if(k.verifier.verify(m,sig)) throw new AssertionError(p.name+" accepted modified message");
    }
    static String csv(Sample s) {
        return String.join(",",s.name,""+s.messageBytes,""+s.index,""+s.publicBytes,""+s.signatureBytes,
                ""+s.genNs,""+s.signNs,""+s.verifyNs,""+s.genAlloc,""+s.signAlloc,""+s.verifyAlloc);
    }
    static void run(int warmup,int count,int messageBytes,Path dest) throws IOException,GeneralSecurityException {
        if(warmup<0 || warmup>10000 || count<1 || count>10000 || messageBytes<8 || messageBytes>1048576)
            throw new IllegalArgumentException("warmup 0..10000, samples 1..10000, message bytes 8..1048576");
        var skipped=new ArrayList<String>(); var ps=profiles(skipped); var alloc=new Allocation();
        for(var p:ps) smoke(p);
        var rows=new ArrayList<Sample>();
        for(int i=-warmup;i<count;i++) {
            byte[] m=message(messageBytes,i);
            for(int j=0;j<ps.size();j++) {
                var p=ps.get(Math.floorMod(i+j,ps.size()));
                var s=sample(p,m,i,alloc);
                if(i>=0) rows.add(s);
            }
        }
        Files.createDirectories(dest);
        try(var w=Files.newBufferedWriter(dest.resolve("samples.csv"))) {
            w.write("profile,message_bytes,sample,public_key_bytes,signature_bytes,keygen_ns,sign_ns,verify_ns,keygen_alloc_bytes,sign_alloc_bytes,verify_alloc_bytes\n");
            for(var s:rows) {w.write(csv(s));w.newLine();}
        }
        var metadata=new ArrayList<String>();
        metadata.add("RIOT-Q v0.6 exploratory benchmark; no security equivalence implied");
        metadata.add("java="+System.getProperty("java.runtime.version")); metadata.add("vendor="+System.getProperty("java.vendor"));
        metadata.add("vm="+System.getProperty("java.vm.name")); metadata.add("vm_args="+ManagementFactory.getRuntimeMXBean().getInputArguments());
        metadata.add("os="+System.getProperty("os.name")+" "+System.getProperty("os.version")+" "+System.getProperty("os.arch"));
        metadata.add("available_processors="+Runtime.getRuntime().availableProcessors());
        metadata.add("max_heap_bytes="+Runtime.getRuntime().maxMemory());
        metadata.add("sha256_provider="+MessageDigest.getInstance("SHA-256").getProvider().getName());
        metadata.add("sha384_provider="+MessageDigest.getInstance("SHA-384").getProvider().getName());
        metadata.add("warmup_per_profile="+warmup);metadata.add("samples_per_profile="+count);metadata.add("message_bytes="+messageBytes);
        metadata.add("thread_allocation_supported="+(alloc.bean!=null)); metadata.add("gc="+ManagementFactory.getGarbageCollectorMXBeans().stream().map(x->x.getName()).toList());
        for(var p:ps) metadata.add(p.name+": key encoding="+p.keyEncoding+", provider="+p.provider);
        metadata.addAll(skipped); Files.write(dest.resolve("environment.txt"),metadata);
        try(var w=Files.newBufferedWriter(dest.resolve("summary.csv"))) {
            w.write("profile,samples,public_key_bytes,signature_bytes,keygen_p50_ns,keygen_p95_ns,sign_p50_ns,sign_p95_ns,verify_p50_ns,verify_p95_ns,keygen_p50_alloc_bytes,sign_p50_alloc_bytes,verify_p50_alloc_bytes,signature_bytes_per_1000,signature_plus_public_key_bytes_per_1000\n");
            for(var p:ps) {
                var r=rows.stream().filter(s->s.name.equals(p.name)).toList(); var first=r.getFirst();
                long g50=percentile(r.stream().mapToLong(Sample::genNs).toArray(),50), g95=percentile(r.stream().mapToLong(Sample::genNs).toArray(),95);
                long s50=percentile(r.stream().mapToLong(Sample::signNs).toArray(),50), s95=percentile(r.stream().mapToLong(Sample::signNs).toArray(),95);
                long v50=percentile(r.stream().mapToLong(Sample::verifyNs).toArray(),50), v95=percentile(r.stream().mapToLong(Sample::verifyNs).toArray(),95);
                long ga=allocationMedian(r.stream().mapToLong(Sample::genAlloc).toArray()), sa=allocationMedian(r.stream().mapToLong(Sample::signAlloc).toArray()), va=allocationMedian(r.stream().mapToLong(Sample::verifyAlloc).toArray());
                w.write(String.join(",",p.name,""+r.size(),""+first.publicBytes,""+first.signatureBytes,""+g50,""+g95,""+s50,""+s95,""+v50,""+v95,""+ga,""+sa,""+va,""+(1000L*first.signatureBytes),""+(1000L*(first.signatureBytes+first.publicBytes))));w.newLine();
                System.out.printf(Locale.ROOT,"%-14s keygen %8.3f ms | sign %8.3f ms | verify %8.3f ms (p50)%n",p.name,g50/1e6,s50/1e6,v50/1e6);
            }
        }
        for(var s:skipped) System.out.println("SKIP "+s);
        System.out.println("Wrote "+rows.size()+" samples to "+dest.toAbsolutePath()+" (not a security proof).");
    }
    static long allocationMedian(long[] a) { return Arrays.stream(a).anyMatch(x->x<0)?-1:percentile(a,50); }
    public static void main(String[] args) throws Exception {
        if(args.length>4) throw new IllegalArgumentException("Usage: Benchmark [warmup] [samples] [messageBytes] [outputDirectory]");
        run(args.length>0?Integer.parseInt(args[0]):20,args.length>1?Integer.parseInt(args[1]):100,
                args.length>2?Integer.parseInt(args[2]):256,Path.of(args.length>3?args[3]:"target/benchmarks"));
    }
}
