"""Vendored ports of logpai/loglizer models for D2e-g (benchmark specification porting policy).

Each module ports one official loglizer implementation with its math verbatim;
the only deviations are interface-level (no prints, continuous score access)
and are documented in each module's header per the benchmark specification adaptation-notes
obligation. Hyperparameters are upstream defaults, untuned.

Sources (logpai/loglizer, Apache-2.0):
- pca.py               <- loglizer/models/PCA.py      (Xu et al., SOSP 2009)
- invariants_miner.py  <- loglizer/models/InvariantsMiner.py (Lou et al., ATC 2010)
- log_clustering.py    <- loglizer/models/LogClustering.py   (Lin et al., ICSE 2016)
"""
