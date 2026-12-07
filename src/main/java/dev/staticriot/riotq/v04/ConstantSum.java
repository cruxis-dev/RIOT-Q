package dev.staticriot.riotq.v04;

import java.math.BigInteger;
import java.util.Arrays;

/** Exact lexicographic ranking of bounded compositions. Research only. */
final class ConstantSum {
    private static final BigInteger ZERO = BigInteger.ZERO;
    final int n, top, sum;
    private final BigInteger[][] counts;

    ConstantSum(int n, int top) {
        this.n=n; this.top=top; this.sum=n*top/2;
        counts=new BigInteger[n+1][sum+1];
        Arrays.fill(counts[0], ZERO); counts[0][0]=BigInteger.ONE;
        for (int k=1;k<=n;k++) {
            BigInteger window=ZERO;
            for(int s=0;s<=sum;s++) {
                window=window.add(counts[k-1][s]);
                if(s>top) window=window.subtract(counts[k-1][s-top-1]);
                counts[k][s]=window;
            }
        }
    }
    private BigInteger count(int k,int s) {
        return s<0 || s>sum ? ZERO : counts[k][s];
    }
    BigInteger capacity() { return count(n,sum); }
    int[] encode(BigInteger rank) {
        if(rank.signum()<0 || rank.compareTo(capacity())>=0) throw new IllegalArgumentException("rank");
        int[] out=new int[n]; int remaining=sum;
        for(int i=0;i<n;i++) {
            boolean found=false;
            for(int v=0;v<=Math.min(top,remaining);v++) {
                BigInteger c=count(n-i-1,remaining-v);
                if(rank.compareTo(c)<0) {out[i]=v; remaining-=v; found=true; break;}
                rank=rank.subtract(c);
            }
            if(!found) throw new IllegalStateException("unrank");
        }
        return out;
    }
    BigInteger decode(int[] positions) {
        if(positions.length!=n) throw new IllegalArgumentException("length");
        BigInteger rank=ZERO; int remaining=sum;
        for(int i=0;i<n;i++) {
            int v=positions[i];
            if(v<0 || v>top || v>remaining) throw new IllegalArgumentException("digit");
            for(int d=0;d<v;d++) rank=rank.add(count(n-i-1,remaining-d));
            remaining-=v;
        }
        if(remaining!=0) throw new IllegalArgumentException("sum");
        return rank;
    }
}
