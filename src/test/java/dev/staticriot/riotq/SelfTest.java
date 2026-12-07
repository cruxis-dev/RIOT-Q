package dev.staticriot.riotq;
import java.util.Random;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class SelfTest {
    private static int checks;
    private static void check(boolean value, String name) {
        if (!value) throw new AssertionError(name); checks++;
    }
    public static void main(String[] args) {
        Random rng = new Random(20261207L);
        for (int a=1; a<256; a++) {
            boolean inverse=false;
            for(int b=1;b<256;b++) if(RiotQ.multiply(a,b)==1) inverse=true;
            check(inverse,"field inverse");
        }
        for(int t=0;t<1000;t++) {
            byte[] a=new byte[32],b=new byte[32];rng.nextBytes(a);rng.nextBytes(b);
            if(Arrays.equals(a,b)) b[0]^=1;
            int[] p=RiotQ.encode(a),q=RiotQ.encode(b);
            int lower=0,higher=0,sum=0;
            for(int i=0;i<80;i++){if(p[i]<q[i])lower++;if(p[i]>q[i])higher++;sum+=p[i];}
            check(lower>=9 && higher>=9,"directed distance");
            check(sum==10200,"constant sum");
        }
        // Construct a degree-31 polynomial vanishing at x=1..31, attaining distance 9.
        int[] coeff = new int[32]; coeff[0]=1;
        for(int root=1;root<=31;root++) {
            int[] next=new int[32];
            for(int i=0;i<root;i++){next[i]^=RiotQ.multiply(coeff[i],root);next[i+1]^=coeff[i];}
            coeff=next;
        }
        byte[] edge=new byte[32];for(int i=0;i<32;i++)edge[i]=(byte)coeff[i];
        int[] p=RiotQ.encode(edge),q=RiotQ.encode(new byte[32]);int lower=0,higher=0;
        for(int i=0;i<80;i++){if(p[i]<q[i])lower++;if(p[i]>q[i])higher++;}
        check(lower==9&&higher==9,"exact minimum directed distance");
        for(int t=0;t<3;t++) {
            var key=RiotQ.generate();byte[] pk=key.publicKey();
            byte[] m=("test-network transaction "+t).getBytes(StandardCharsets.UTF_8);
            byte[] sig=key.sign(m);
            check(pk.length==64 && sig.length==2560,"lengths");
            check(RiotQ.verify(pk,m,sig),"valid signature");
            byte[] altered=m.clone();altered[0]^=1;
            check(!RiotQ.verify(pk,altered,sig),"changed message");
            byte[] broken=sig.clone();broken[0]^=1;
            check(!RiotQ.verify(pk,m,broken),"changed signature");
            byte[] wrong=pk.clone();wrong[63]^=1;
            check(!RiotQ.verify(wrong,m,sig),"changed key");
            check(!RiotQ.verify(pk,m,Arrays.copyOf(sig,sig.length-1)),"truncated signature");
            check(!RiotQ.verify(null,m,sig),"null key");
            try{key.sign(m);throw new AssertionError("key reuse");}catch(IllegalStateException expected){checks++;}
        }
        System.out.println("Passed "+checks+" checks (not a security proof).");
    }
}
