package dev.staticriot.riotq.v05;

import java.math.BigInteger;
import java.util.Arrays;

/** Exact lexicographic ranking of bounded compositions. Research only. */
final class SpreadEncoding {
    private static final BigInteger ZERO = BigInteger.ZERO;
    final int n, top, sum;
    private final BigInteger[][] counts;

    SpreadEncoding(int n, int top) {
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
    // Select the midpoint of each equal-width interval in rank space.
    BigInteger spreadRank(BigInteger value, int bits) {
        BigInteger d=BigInteger.ONE.shiftLeft(bits), c=capacity();
        if(bits<1 || c.compareTo(d)<0 || value.signum()<0 || value.compareTo(d)>=0)
            throw new IllegalArgumentException("digest rank");
        return value.shiftLeft(1).add(BigInteger.ONE).multiply(c).shiftRight(bits+1);
    }
    int[] spread(BigInteger value,int bits){return encode(spreadRank(value,bits));}
    BigInteger recover(int[] positions,int bits){
        BigInteger d=BigInteger.ONE.shiftLeft(bits), c=capacity(), y=decode(positions);
        if(bits<1 || c.compareTo(d)<0)throw new IllegalArgumentException("bits");
        BigInteger numerator=y.multiply(d).shiftLeft(1).subtract(c), denominator=c.shiftLeft(1);
        BigInteger r=numerator.signum()<=0 ? ZERO : numerator.add(denominator).subtract(BigInteger.ONE).divide(denominator);
        if(r.compareTo(d)>=0 || !spreadRank(r,bits).equals(y))throw new IllegalArgumentException("unused rank");
        return r;
    }
    // Exact number of selected midpoint ranks strictly below an integer boundary.
    BigInteger selectedBelow(BigInteger boundary,int bits){
        BigInteger d=BigInteger.ONE.shiftLeft(bits), c=capacity();
        if(bits<1 || c.compareTo(d)<0 || boundary.signum()<0 || boundary.compareTo(c)>0)throw new IllegalArgumentException("boundary");
        BigInteger numerator=boundary.multiply(d).shiftLeft(1).subtract(c), denominator=c.shiftLeft(1);
        return numerator.signum()<=0 ? ZERO : numerator.add(denominator).subtract(BigInteger.ONE).divide(denominator).min(d);
    }
    BigInteger firstBoundary(int digit){
        if(digit<0 || digit>top+1)throw new IllegalArgumentException("digit");
        BigInteger b=ZERO;
        for(int i=0;i<digit;i++)b=b.add(count(n-1,sum-i));
        return b;
    }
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
