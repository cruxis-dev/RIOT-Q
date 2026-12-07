package dev.staticriot.riotq.v06;

import java.nio.file.*;
import java.util.*;

/** Tests benchmark bookkeeping and valid/modified-message verification, not security. */
public final class V06Test {
    private static int checks;
    private static void check(boolean b) { if(!b) throw new AssertionError("check "+(checks+1));checks++; }
    public static void main(String[] args) throws Exception {
        check(Benchmark.percentile(new long[]{9,1,7,3,5},50)==5);
        check(Benchmark.percentile(new long[]{9,1,7,3,5},95)==9);
        check(Benchmark.percentile(new long[]{4,1},50)==1);
        check(Benchmark.delta(2,7)==5); check(Benchmark.delta(-1,7)==-1);check(Benchmark.delta(7,2)==-1);
        check(Benchmark.allocationMedian(new long[]{1,-1,3})==-1);
        check(Benchmark.allocationMedian(new long[]{1,3,2})==2);
        check(Arrays.equals(Benchmark.message(256,0),Benchmark.message(256,0)));
        check(!Arrays.equals(Benchmark.message(256,0),Benchmark.message(256,1)));
        check(Benchmark.message(8,0).length==8);
        Path dir=Files.createTempDirectory("riotq-benchmark-test-");
        try {
            Benchmark.run(0,2,32,dir);
            var p=Benchmark.profiles(new ArrayList<>()); int n=p.size();
            check(n>=7); check(p.stream().map(Benchmark.Profile::name).distinct().count()==n);
            var samples=Files.readAllLines(dir.resolve("samples.csv"));
            var summary=Files.readAllLines(dir.resolve("summary.csv"));
            check(samples.size()==1+2*n);check(summary.size()==1+n);
            check(Files.readString(dir.resolve("environment.txt")).contains("samples_per_profile=2"));
            var byName=new HashMap<String,Benchmark.Profile>(); for(var prof:p) byName.put(prof.name(),prof);
            Set<String> seen=new HashSet<>();
            for(var row:samples.subList(1,samples.size())) {
                var a=row.split(",");check(a.length==11); check(byName.containsKey(a[0]));
                check(Integer.parseInt(a[1])==32);check(seen.add(a[0]+":"+a[2]));
                check(Integer.parseInt(a[3])>0); check(Integer.parseInt(a[4])==byName.get(a[0]).expectedSignature());
                for(int i=5;i<8;i++)check(Long.parseLong(a[i])>=0);
                for(int i=8;i<11;i++)check(Long.parseLong(a[i])>=-1);
            }
            for(var row:summary.subList(1,summary.size())) {
                var a=row.split(",");check(a.length==15);check(a[1].equals("2"));
                long pub=Long.parseLong(a[2]), sig=Long.parseLong(a[3]);
                check(Long.parseLong(a[13])==1000*sig);check(Long.parseLong(a[14])==1000*(pub+sig));
                for(int i=4;i<=8;i+=2)check(Long.parseLong(a[i])<=Long.parseLong(a[i+1]));
            }
            try { Benchmark.run(0,0,32,dir);throw new AssertionError("invalid count accepted"); } catch(IllegalArgumentException expected){check(true);}
        } finally {
            try(var paths=Files.walk(dir)){for(var path:paths.sorted(Comparator.reverseOrder()).toList())Files.delete(path);}
        }
        System.out.println("Passed "+checks+" v0.6 benchmark checks (provider-dependent count; not a security proof).");
    }
}
