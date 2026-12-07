#!/usr/bin/env python3
"""Exact combinatorial capacity study, not a cryptographic security test."""
from math import comb, log2
from itertools import product


def rank_size(chains, positions, total):
    """Coefficient of x^total in (1+x+...+x^(positions-1))^chains."""
    if chains < 1 or positions < 2:
        raise ValueError('invalid dimensions')
    if not 0 <= total <= chains * (positions - 1):
        return 0
    return sum((-1)**j * comb(chains, j) * comb(total-j*positions+chains-1, chains-1)
               for j in range(min(chains, total//positions)+1))


def capacity(chains, positions):
    return rank_size(chains, positions, chains*(positions-1)//2)


def minimum_chains(bits, positions):
    n = 1
    while capacity(n, positions) < 1 << bits:
        n += 1
    return n


def main():
    # Validate formula against exhaustive enumeration on small grids.
    checked = 0
    for n in range(1, 5):
        for w in range(2, 6):
            counts = [0]*(n*(w-1)+1)
            for digits in product(range(w), repeat=n):
                counts[sum(digits)] += 1
            for s, count in enumerate(counts):
                assert rank_size(n, w, s) == count
                checked += 1
            assert capacity(n, w) == max(counts)
            checked += 1
    print(f'{checked} exact enumeration checks passed (not a security proof).')
    print('bits  positions  min_chains  signature_B  center_sign_hashes  center_verify_hashes')
    for bits in (256, 384):
        for w in (16, 256, 4096, 8192):
            n = minimum_chains(bits, w)
            s = n*(w-1)//2
            assert capacity(n, w) >= 1 << bits
            assert n == 1 or capacity(n-1,w) < 1 << bits
            print(f'{bits:4} {w:10} {n:11} {32*n:12} {s:19} {n*(w-1)-s:21}')
    print('\n32-chain capacity (1024 bytes with 32-byte blocks):')
    for w in (256,4096,8192):
        c = capacity(32,w)
        print(f'{w:5} positions: log2(capacity)={log2(c):.3f}; supports all 384-bit digests: {c >= 1<<384}')
    assert capacity(32,4096) < 1<<384 <= capacity(32,8192)
    assert minimum_chains(384,256) == 50
    print('Parameter assertions passed.')

if __name__ == '__main__':
    main()
