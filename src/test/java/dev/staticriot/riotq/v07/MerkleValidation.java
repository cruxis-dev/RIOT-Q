package dev.staticriot.riotq.v07;

import java.io.*;
import java.nio.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.*;
import static java.nio.file.StandardOpenOption.*;

/** Disposable-wallet research tests. Not a production checkpoint or security proof. */
public final class MerkleValidation {
    private static int checks;
    private static final byte[] MSG = "RIOT-Q synthetic validation".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static void check(boolean b,String description) { if(!b) throw new AssertionError(description); checks++; }
    @FunctionalInterface interface Task { void run() throws Exception; }
    private static void rejects(Task action,String label) throws Exception {
        try { action.run(); } catch(IOException | IllegalArgumentException | IllegalStateException expected) { checks++; return; }
        throw new AssertionError("Expected rejection: "+label);
    }
    /** File-backed, same-host test fixture. No protection against rollback of this file itself. */
    private record Checkpoint(Path file) implements MerkleWallet.Checkpoint {
        static final Object GUARD=new Object();
        static Checkpoint enroll(Path file,byte[] root) throws IOException {
            try(FileChannel c=FileChannel.open(file,CREATE_NEW,WRITE)) {
                ByteBuffer b=ByteBuffer.allocate(57).put(root).putInt(0); b.flip();
                while(b.hasRemaining()) c.write(b); c.force(true);
            } return new Checkpoint(file);
        }
        private int access(byte[] root,Integer reserve) throws IOException {
            synchronized(GUARD) { try(FileChannel c=FileChannel.open(file,READ,WRITE); FileLock l=c.lock()) {
                if(c.size()!=57) throw new IOException("invalid checkpoint size");
                ByteBuffer b=ByteBuffer.allocate(57); while(b.hasRemaining()) if(c.read(b)<0) throw new IOException("truncated checkpoint"); b.flip();
                byte[] stored=new byte[53]; b.get(stored); int index=b.getInt();
                if(!Arrays.equals(root,stored)||index<0||index>256) throw new IOException("invalid checkpoint");
                if(reserve!=null) {
                    if(index!=reserve || index>=256) throw new IOException("checkpoint CAS failed");
                    ByteBuffer n=ByteBuffer.allocate(4).putInt(index+1); n.flip(); c.position(53);
                    while(n.hasRemaining()) c.write(n); c.force(true);
                } return index;
            }}
        }
        public int nextIndex(byte[] root) throws IOException { return access(root,null); }
        public void reserve(byte[] root,int expected) throws IOException { access(root,expected); }
    }
    private static byte[] message(int i) { return ByteBuffer.allocate(MSG.length+4).put(MSG).putInt(i).array(); }
    private static long now(){return System.nanoTime();}
    private static void erase(Path dir) throws IOException {
        try(var stream=Files.walk(dir)) { for(Path p:stream.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p); }
    }
    private static void basic(Path base,int height) throws Exception {
        Path dir=base.resolve("exhaust-"+height); byte[] root; byte[] first=null;
        try(MerkleWallet w=MerkleWallet.create(dir,height,false)) {
            root=w.publicKey(); check(root.length==53,"root size");
            for(int i=0;i<w.capacity();i++) {
                byte[] sig=w.sign(message(i),null); if(i==0) first=sig.clone();
                check(MerkleWallet.signatureIndex(sig)==i,"sequential unique index");
                check(sig.length==MerkleWallet.signatureBytes(height),"signature length");
                check(MerkleWallet.verify(root,message(i),sig),"valid signature");
                check(!MerkleWallet.verify(root,message(i+1),sig),"wrong message");
            }
            check(w.nextIndex(null)==w.capacity(),"exhausted count"); rejects(()->w.sign(MSG,null),"exhaustion");
        }
        try(MerkleWallet w=MerkleWallet.open(dir)) { check(Arrays.equals(root,w.publicKey()),"root persists"); rejects(()->w.sign(MSG,null),"exhaustion persists"); }
        byte[] sig=first;
        for(int offset:new int[]{0,3,4,83,84,sig.length-1}) { byte[] bad=sig.clone();bad[offset]^=1; check(!MerkleWallet.verify(root,message(0),bad),"signature mutation"); }
        byte[] badRoot=root.clone();badRoot[52]^=1;check(!MerkleWallet.verify(badRoot,message(0),sig),"wrong root");
        check(!MerkleWallet.verify(root,message(0),Arrays.copyOf(sig,sig.length-1)),"truncation");
        check(!MerkleWallet.verify(root,message(0),Arrays.copyOf(sig,sig.length+1)),"trailing bytes");
        check(!MerkleWallet.verify(root,message(0),null),"null signature");
        System.out.println("Exhaustion: "+(1<<height)+" signatures; next signing rejected after reopening");
    }
    private static void recovery(Path base) throws Exception {
        Path dir=base.resolve("recovery"), log=dir.resolve("state.log"), cpFile=base.resolve("checkpoint.bin"); byte[] backup,root;
        try(MerkleWallet w=MerkleWallet.create(dir,3,true)) {
            root=w.publicKey(); Checkpoint cp=Checkpoint.enroll(cpFile,root); backup=Files.readAllBytes(log);
            rejects(()->w.sign(MSG,null),"checkpoint required");
            check(MerkleWallet.verify(root,MSG,w.sign(MSG,cp)),"checkpoint signature");
        }
        byte[] latest=Files.readAllBytes(log); Files.write(log,backup,TRUNCATE_EXISTING);
        try(MerkleWallet w=MerkleWallet.open(dir)) { rejects(()->w.sign(MSG,new Checkpoint(cpFile)),"valid-prefix rollback"); }
        Files.write(log,latest,TRUNCATE_EXISTING);
        try(MerkleWallet w=MerkleWallet.open(dir)) {
            Checkpoint cp=new Checkpoint(cpFile); check(w.nextIndex(cp)==1,"checkpoint persists");
            rejects(()->cp.reserve(root,0),"stale CAS");
            rejects(()->w.sign(MSG,new Checkpoint(base.resolve("absent.bin"))),"missing checkpoint");
            check(w.nextIndex(cp)==1,"unavailable checkpoint consumed no key");
        }
        Files.write(log,new byte[]{1},APPEND); rejects(()->{try(MerkleWallet w=MerkleWallet.open(dir)){}},"partial journal");
        Files.write(log,latest,TRUNCATE_EXISTING);
        System.out.println("Recovery: rollback, stale CAS, missing checkpoint and partial journal rejected");
    }
    private static byte[] retry(MerkleWallet w,byte[] msg) throws Exception {
        for(int i=0;i<2000;i++) {try{return w.sign(msg,null);}catch(IOException e){if(!"wallet journal busy".equals(e.getMessage())) throw e;Thread.sleep(5);}}
        throw new IOException("lock retry budget exhausted");
    }
    private static void threaded(Path base) throws Exception {
        Path dir=base.resolve("threads");byte[] root;
        try(MerkleWallet w=MerkleWallet.create(dir,5,false)){root=w.publicKey();}
        var pool=Executors.newFixedThreadPool(4);var futures=new ArrayList<Future<List<byte[]>>>();
        try {
            for(int t=0;t<4;t++) futures.add(pool.submit(()->{var results=new ArrayList<byte[]>();try(MerkleWallet w=MerkleWallet.open(dir)){for(int i=0;i<8;i++)results.add(retry(w,MSG));}return results;}));
            Set<Integer> indices=new HashSet<>(); for(var f:futures) for(byte[] sig:f.get(60,TimeUnit.SECONDS)) {check(MerkleWallet.verify(root,MSG,sig),"thread signature");check(indices.add(MerkleWallet.signatureIndex(sig)),"thread duplicate");}
            check(indices.size()==32,"thread count");
        } finally {pool.shutdownNow();}
        System.out.println("Concurrency: 32 signatures from four threads; zero duplicate indices");
    }
    private static String childClasspath() throws Exception {
        return Stream.of(MerkleValidation.class,MerkleWallet.class).map(c->{try{return Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();}catch(Exception e){throw new IllegalStateException(e);}}).distinct().collect(Collectors.joining(File.pathSeparator));
    }
    private static Process child(Path output,String... args) throws Exception {
        var command=new ArrayList<>(List.of(Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"java.exe":"java").toString(),"-Xmx256m","-cp",childClasspath(),MerkleValidation.class.getName()));
        command.addAll(List.of(args)); return new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile()).start();
    }
    private static void waitFor(Process p,int code) throws Exception {if(!p.waitFor(90,TimeUnit.SECONDS)){p.destroyForcibly();p.waitFor();throw new IOException("child timeout");}check(p.exitValue()==code,"child exit: "+p.exitValue());}
    private static MerkleWallet openRetry(Path dir) throws Exception {
        for(int i=0;i<2000;i++) {try{return MerkleWallet.open(dir);}catch(IOException e){if(!"wallet journal busy".equals(e.getMessage()))throw e;Thread.sleep(5);}}throw new IOException("open retry exhausted");
    }
    private static void processes(Path base) throws Exception {
        Path dir=base.resolve("processes");byte[] root;try(MerkleWallet w=MerkleWallet.create(dir,5,false)){root=w.publicKey();}
        Path a=base.resolve("worker-a.log"), b=base.resolve("worker-b.log");Process p=child(a,"worker",dir.toString()), q=child(b,"worker",dir.toString());
        try{waitFor(p,0);waitFor(q,0);}finally{if(p.isAlive())p.destroyForcibly();if(q.isAlive())q.destroyForcibly();}
        Set<Integer> indices=new HashSet<>();for(Path log:List.of(a,b))for(String line:Files.readAllLines(log)) {
            byte[] sig=Base64.getDecoder().decode(line);check(MerkleWallet.verify(root,MSG,sig),"process signature");check(indices.add(MerkleWallet.signatureIndex(sig)),"process duplicate");
        }check(indices.size()==16,"process count");
        try(MerkleWallet w=MerkleWallet.open(dir)){check(w.nextIndex(null)==16,"process persistence");}
        System.out.println("Cross-process: 16 signatures from two JVMs; zero duplicate indices");
    }
    private static void crash(Path base) throws Exception {
        Path dir=base.resolve("crash"), cpFile=base.resolve("crash-cp.bin");byte[] root;
        try(MerkleWallet w=MerkleWallet.create(dir,3,true)){root=w.publicKey();Checkpoint.enroll(cpFile,root);}
        Process p=child(base.resolve("crash.log"),"crash-worker",dir.toString(),cpFile.toString());waitFor(p,77);
        try(MerkleWallet w=MerkleWallet.open(dir)){
            Checkpoint cp=new Checkpoint(cpFile);check(w.nextIndex(cp)==1,"crash burned index");byte[] sig=w.sign(MSG,cp);check(MerkleWallet.signatureIndex(sig)==1,"crash never reuses index zero");check(MerkleWallet.verify(root,MSG,sig),"post-crash signature");
        }System.out.println("Crash fixture: forced JVM halt after checkpoint reservation; index zero consumed");
    }
    private static void fuzz(Path base,int count) throws Exception {
        try(MerkleWallet w=MerkleWallet.create(base.resolve("fuzz"),2,false)){
            byte[] root=w.publicKey(),sig=w.sign(MSG,null); Random random=new Random(731);
            for(int i=0;i<count;i++) {byte[] bad=sig.clone();int pos=random.nextInt(bad.length);bad[pos]^=(byte)(1<<random.nextInt(8));check(!MerkleWallet.verify(root,MSG,bad),"mutated signature accepted");}
            System.out.println("Fuzz: "+count+" deterministic single-bit mutations rejected");
        }
    }
    private static final com.sun.management.ThreadMXBean ALLOC = allocationBean();
    private static com.sun.management.ThreadMXBean allocationBean(){
        var bean=java.lang.management.ManagementFactory.getThreadMXBean();
        if(bean instanceof com.sun.management.ThreadMXBean b && b.isThreadAllocatedMemorySupported()) {
            try{if(!b.isThreadAllocatedMemoryEnabled())b.setThreadAllocatedMemoryEnabled(true);return b;}catch(RuntimeException ignored){}
        }return null;
    }
    private static long allocated(){return ALLOC==null?-1:ALLOC.getThreadAllocatedBytes(Thread.currentThread().threadId());}
    private record Sample(int height,String operation,long ns,long allocatedBytes){}
    private static Sample sample(int height,String op,long start,long initial){long elapsed=now()-start,end=allocated();return new Sample(height,op,elapsed,initial<0||end<0?-1:end-initial);}

    private static void benchmark(Path base,Path output,int total) throws Exception {
        var samples=new ArrayList<Sample>(); int done=0,wallets=0;
        // Independent random disposable wallets; do not time validation overhead in sign measurements.
        for(int h:new int[]{1,4,8}) {
            Path dir=base.resolve("bench-"+h);long before=allocated(),start=now();byte[] root;
            try(MerkleWallet w=MerkleWallet.create(dir,h,false)){samples.add(sample(h,"initialize",start,before));root=w.publicKey();}
            before=allocated();start=now();try(MerkleWallet w=MerkleWallet.open(dir)){samples.add(sample(h,"reopen",start,before));int n=Math.min(w.capacity(),32);
                for(int i=0;i<n;i++){byte[] msg=message(i);before=allocated();start=now();byte[] sig=w.sign(msg,null);samples.add(sample(h,"sign_local",start,before));before=allocated();start=now();boolean ok=MerkleWallet.verify(root,msg,sig);samples.add(sample(h,"verify",start,before));check(ok,"benchmark verify");}}
        }
        // File-backed checkpoint timing is separate from local-only timing.
        Path cpDir=base.resolve("bench-checkpoint");try(MerkleWallet w=MerkleWallet.create(cpDir,5,true)){
            Checkpoint cp=Checkpoint.enroll(base.resolve("bench-cp.bin"),w.publicKey());for(int i=0;i<32;i++){byte[] msg=message(i);long before=allocated(),start=now();byte[] sig=w.sign(msg,cp);samples.add(sample(5,"sign_checkpoint_fixture",start,before));check(MerkleWallet.verify(w.publicKey(),msg,sig),"checkpoint benchmark verify");}
        }
        long stressStart=now();while(done<total){int n=Math.min(256,total-done);int height=Math.max(1,32-Integer.numberOfLeadingZeros(n-1));Path dir=base.resolve("stress-"+wallets);Set<Integer> indices=new HashSet<>();
            try(MerkleWallet w=MerkleWallet.create(dir,height,false)){byte[] root=w.publicKey();for(int i=0;i<n;i++){byte[] msg=message(done+i),sig=w.sign(msg,null);check(indices.add(MerkleWallet.signatureIndex(sig)),"stress duplicate");check(MerkleWallet.verify(root,msg,sig),"stress signature");}}done+=n;wallets++;erase(dir);if(wallets%5==0)System.out.println("Stress progress: "+done+"/"+total);}
        try(var writer=Files.newBufferedWriter(output.resolve("samples.csv"))){writer.write("height,operation,nanoseconds,allocated_bytes\n");for(var s:samples)writer.write(s.height+","+s.operation+","+s.ns+","+s.allocatedBytes+"\n");}
        try(var writer=Files.newBufferedWriter(output.resolve("summary.csv"))){writer.write("height,operation,count,p50_ms,p95_ms,p99_ms,max_ms\n");var groups=samples.stream().collect(Collectors.groupingBy(s->s.height+","+s.operation,TreeMap::new,Collectors.mapping(Sample::ns,Collectors.toList())));for(var e:groups.entrySet()){var v=e.getValue();Collections.sort(v);writer.write(String.format(Locale.ROOT,"%s,%d,%.6f,%.6f,%.6f,%.6f%n",e.getKey(),v.size(),percentile(v,.5),percentile(v,.95),percentile(v,.99),percentile(v,1)));}}
        Files.writeString(output.resolve("stress-results.txt"),"signatures="+done+"\nwallets="+wallets+"\nduplicate_indices=0\ninvalid_signatures=0\nwall_seconds="+((now()-stressStart)/1e9)+"\n");System.out.println("Stress: "+done+" signatures across "+wallets+" wallets; all verified");
    }
    private static double percentile(List<Long> sorted,double p){return sorted.get(Math.max(0,(int)Math.ceil(p*sorted.size())-1))/1e6;}
    public static void main(String[] args) throws Exception {
        if(args.length>0&&args[0].equals("worker")){try(MerkleWallet w=openRetry(Path.of(args[1]))){for(int i=0;i<8;i++)System.out.println(Base64.getEncoder().encodeToString(retry(w,MSG)));}return;}
        if(args.length>0&&args[0].equals("crash-worker")){Checkpoint cp=new Checkpoint(Path.of(args[2]));try(MerkleWallet w=MerkleWallet.open(Path.of(args[1]))){w.sign(MSG,new MerkleWallet.Checkpoint(){public int nextIndex(byte[] root)throws IOException{return cp.nextIndex(root);}public void reserve(byte[] root,int index)throws IOException{cp.reserve(root,index);Runtime.getRuntime().halt(77);}});}throw new AssertionError("halt not reached");}
        String mode=args.length==0?"quick":args[0];if(!Set.of("quick","smoke","full").contains(mode)||args.length>1)throw new IllegalArgumentException("quick | smoke | full");
        boolean extended=!mode.equals("quick");Path output=Path.of("target","merkle-benchmarks").toAbsolutePath();Path base=Files.createTempDirectory("riotq-merkle-validation-");
        try{if(extended){Files.createDirectories(output);for(String name:List.of("samples.csv","summary.csv","stress-results.txt","environment.txt","validation-results.txt"))Files.deleteIfExists(output.resolve(name));}basic(base,extended?8:4);recovery(base);threaded(base);fuzz(base,extended?1000:32);
            if(extended){processes(base);crash(base);benchmark(base,output,mode.equals("full")?10000:32);Files.writeString(output.resolve("environment.txt"),"mode="+mode+"\njava="+System.getProperty("java.runtime.version")+"\nos="+System.getProperty("os.name")+"\nprocessors="+Runtime.getRuntime().availableProcessors()+"\nmax_heap="+Runtime.getRuntime().maxMemory()+"\npercentile=nearest rank; initialization/reopen single observation per height; no dedicated warmup\ncheckpoint=local file fixture; not production\nallocation_bytes=-1 when unsupported; allocated bytes not peak memory\n");Files.writeString(output.resolve("validation-results.txt"),"mode="+mode+"\nchecks="+checks+"\nresult=PASS\nexhaustion=256\nthread_signatures=32\nprocess_signatures=16\ncrash=halt after checkpoint CAS\nfuzz_mutations=1000\nrollback=checkpoint fixture rejected old journal\n");System.out.println("Reports: "+output);}
            System.out.println("Passed "+checks+" Merkle validation checks ("+mode+"; not a security proof).");
        }finally{erase(base);}
    }
}
