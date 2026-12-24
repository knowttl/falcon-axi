# Changelog

## [2.0.1](https://github.com/knowttl/falcon-axi/compare/npm-v2.0.0...npm-v2.0.1) (2026-12-24)


### Bug Fixes

* fail a traffic exclusion removal that Falcon did not confirm ([ba6af06](https://github.com/knowttl/falcon-axi/commit/ba6af06e4f243b035d6eb2b67286e439615568b4))
* hide whole tokens and quoted values next to other secrets in every run ([ba6af06](https://github.com/knowttl/falcon-axi/commit/ba6af06e4f243b035d6eb2b67286e439615568b4))
* keep the 1.4 rules in hosted runs ([#234](https://github.com/knowttl/falcon-axi/issues/234)) ([ba6af06](https://github.com/knowttl/falcon-axi/commit/ba6af06e4f243b035d6eb2b67286e439615568b4))

## [2.0.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.4.0...npm-v2.0.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* a profile without a writes or rtr setting, and the environment profile, can now preview and send every dedicated write, raw write and identity graphql mutation and run every RTR command the API client allows. Each setting refuses exactly this. FALCON_AXI_READ_ONLY=1 refuses every dedicated write, raw write, identity graphql mutation, RTR execution and search lifecycle command. writes.allowWrites false refuses every dedicated write, raw write and identity graphql mutation. A writes.operations list, including an empty one, refuses every dedicated write it does not name, raw write unless it names "raw-write", and identity graphql mutations unless it names "identity-graphql". Neither write setting refuses search start, search stop, identity activity, host usb or malquery search. rtr.enabled false refuses every RTR command, and an rtr.commands list refuses every RTR command it does not name. rtr.enabled true without rtr.commands refuses every RTR command that is not a read, as in release 1.4.0, which reverts the unreleased change that allowed every command. To keep the old refusals set writes.allowWrites false or a writes.operations list, set rtr.enabled false or an rtr.commands list, or set FALCON_AXI_READ_ONLY=1. FALCON_AXI_HOSTED=1 keeps the release 1.4.0 access rules: dedicated writes need a file profile with writes.allowWrites true and the operation listed, RTR execution needs a file profile with rtr.enabled true, raw write and identity graphql stay gated only by FALCON_AXI_READ_ONLY, and reads without a showSecrets setting print as before. Hosted runs also differ from main where the tool's own client secret and token are hidden in percent escapes of any case and in exact base64 forms, overlapping own secrets are hidden together, an unquoted placeholder no longer keeps the rest of a secret visible, own secrets and tokens are hidden before a long text is cut, a write or RTR command that fails before hand-off says it was not sent, and rtr.enabled true without rtr.commands allows only the read commands. An empty FALCON_AXI_HOSTED or FALCON_AXI_SHOW_SECRETS counts as unset. Hosts that must keep the release behaviour set FALCON_AXI_HOSTED=1 on every start path and pin rtr.enabled and rtr.commands explicitly.

### Features

* let the API client's permissions decide reads, writes and RTR, with optional restrictions and a secrets switch ([#231](https://github.com/knowttl/falcon-axi/issues/231)) ([a2a56dd](https://github.com/knowttl/falcon-axi/commit/a2a56dd9c2ebeb43d040ce695448f98137e16791))


### Bug Fixes

* **detection:** print account, file, and description fields in detection show ([#212](https://github.com/knowttl/falcon-axi/issues/212)) ([611da7f](https://github.com/knowttl/falcon-axi/commit/611da7f56fbc18bb82c0afec691b033abac372a2))
* **identity:** confirm traffic-exclusion removal from re-read snapshot ([#210](https://github.com/knowttl/falcon-axi/issues/210)) ([86e4dad](https://github.com/knowttl/falcon-axi/commit/86e4dad32f3f0ecad297bf8418f70888d90aee62))
* keep proxied requests working when the proxy answers first ([#226](https://github.com/knowttl/falcon-axi/issues/226)) ([16c9d32](https://github.com/knowttl/falcon-axi/commit/16c9d32ee16242baa17f3abc274ebbcd572f8508))
* leave Codex config.toml untouched when installing hooks ([#229](https://github.com/knowttl/falcon-axi/issues/229)) ([0e0eeea](https://github.com/knowttl/falcon-axi/commit/0e0eeea2d67196ebcda7630da987cecbd01f380e))
* let the RTR scope decide which RTR commands run ([#230](https://github.com/knowttl/falcon-axi/issues/230)) ([5cb4f6d](https://github.com/knowttl/falcon-axi/commit/5cb4f6db12b88da46be702bca2f9f0b946cc13b7))
* point the non-durable hook install help at the stable release ([#225](https://github.com/knowttl/falcon-axi/issues/225)) ([96b5d22](https://github.com/knowttl/falcon-axi/commit/96b5d22431ed8e4a1247c28d76f48cd83da6453a))
* **process:** accept standard resources envelope in process show ([#214](https://github.com/knowttl/falcon-axi/issues/214)) ([06dbea1](https://github.com/knowttl/falcon-axi/commit/06dbea17253290594ac2cfc30a742f170c90ecf7))
* reject wildcard FQL filters in application list before API call ([#220](https://github.com/knowttl/falcon-axi/issues/220)) ([1d18482](https://github.com/knowttl/falcon-axi/commit/1d18482738a5ea0983bf6458f372b1a4add46c7e))
* report a connection reset after the response starts as an interrupted response ([#227](https://github.com/knowttl/falcon-axi/issues/227)) ([2789fcb](https://github.com/knowttl/falcon-axi/commit/2789fcb58bffea19873bc3be378c8fdaef654600))
* resolve native pwsh for PowerShell metadata checks on Linux and WSL ([#222](https://github.com/knowttl/falcon-axi/issues/222)) ([14dc41c](https://github.com/knowttl/falcon-axi/commit/14dc41cb0ecfd9ab6c1a323fbffb46088336d303))

## [1.4.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.3.0...npm-v1.4.0) (2026-12-01)


### Features

* enable ungated raw writes and GraphQL mutations ([#203](https://github.com/knowttl/falcon-axi/issues/203)) ([cedffd6](https://github.com/knowttl/falcon-axi/commit/cedffd65d9f5cd6ffec257810400121b8312686a))

## [1.3.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.2.1...npm-v1.3.0) (2026-11-30)


### Features

* add gated Identity Protection traffic exclusion removal ([#200](https://github.com/knowttl/falcon-axi/issues/200)) ([d3c0837](https://github.com/knowttl/falcon-axi/commit/d3c08371997d03f251219b5acfe62185a03eab95))

## [1.2.1](https://github.com/knowttl/falcon-axi/compare/npm-v1.2.0...npm-v1.2.1) (2026-11-21)


### Bug Fixes

* support additional host list fields ([#192](https://github.com/knowttl/falcon-axi/issues/192)) ([faf3941](https://github.com/knowttl/falcon-axi/commit/faf3941d1ac2709358d5c4aa96a3abba2c5e7efe)), closes [#191](https://github.com/knowttl/falcon-axi/issues/191)

## [1.2.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.1.0...npm-v1.2.0) (2026-11-17)


### Features

* add identity policy rule deletion ([#186](https://github.com/knowttl/falcon-axi/issues/186)) ([324b9b0](https://github.com/knowttl/falcon-axi/commit/324b9b09aa99a64d91b16cf396477f7684a1bea2))
* add Identity Protection GraphQL queries ([#182](https://github.com/knowttl/falcon-axi/issues/182)) ([454c6c1](https://github.com/knowttl/falcon-axi/commit/454c6c14dc252212d1adf5612d870de246e966ae))
* add identity sensor aggregation ([#187](https://github.com/knowttl/falcon-axi/issues/187)) ([3ad3909](https://github.com/knowttl/falcon-axi/commit/3ad3909268c80f7d863bf97e191c94577ed4b857))
* add Relay paging to identity graphql ([#184](https://github.com/knowttl/falcon-axi/issues/184)) ([607b498](https://github.com/knowttl/falcon-axi/commit/607b498f1a503079d25de7a405a100d0a6b11cda))


### Bug Fixes

* allow skipped tests in verification slices ([#180](https://github.com/knowttl/falcon-axi/issues/180)) ([f22a643](https://github.com/knowttl/falcon-axi/commit/f22a6433245aa533ace9a433a7ff7463004cb18b))

## [1.1.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.1...npm-v1.1.0) (2026-11-11)


### Features

* **raw:** bind raw write confirmation to host credential revision ([#175](https://github.com/knowttl/falcon-axi/issues/175)) ([cc0c2a1](https://github.com/knowttl/falcon-axi/commit/cc0c2a14ab3c103654aab0bbc50ee0de7151eb52))

## [1.0.1](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.0...npm-v1.0.1) (2026-11-10)


### Bug Fixes

* clarify Windows credential file ACL requirements ([#170](https://github.com/knowttl/falcon-axi/issues/170)) ([1258d4c](https://github.com/knowttl/falcon-axi/commit/1258d4caee691f7e3545a530a2eb3c22c549ca6d))
* reject junctions in Windows credential paths ([#173](https://github.com/knowttl/falcon-axi/issues/173)) ([2d3c982](https://github.com/knowttl/falcon-axi/commit/2d3c98270570f0ac4136ec32d4391cfd653cdcfa))

## [1.0.0](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.0-rc.4...npm-v1.0.0) (2026-11-10)


### Bug Fixes

* classify search status 400 responses as not found ([#167](https://github.com/knowttl/falcon-axi/issues/167)) ([4cf1a3f](https://github.com/knowttl/falcon-axi/commit/4cf1a3f7769a87b05fe0f385eaa9cec0e6369af6))
* preserve native build input hashes on Windows ([#168](https://github.com/knowttl/falcon-axi/issues/168)) ([3f6e12b](https://github.com/knowttl/falcon-axi/commit/3f6e12b4a4fe30d18e57bf9a0b010bdb6a4aad2b))
* reject temporary installations when setting up hooks ([#169](https://github.com/knowttl/falcon-axi/issues/169)) ([ee29397](https://github.com/knowttl/falcon-axi/commit/ee29397938d76c16cc519c444ced93d4778f2e33))
* transition npm releases to stable ([#165](https://github.com/knowttl/falcon-axi/issues/165)) ([49e791e](https://github.com/knowttl/falcon-axi/commit/49e791e403df3bba79503f20aa4d35311d187189))

## [1.0.0-rc.4](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.0-rc.3...npm-v1.0.0-rc.4) (2026-11-09)


### Features

* add guarded raw Falcon API access ([#161](https://github.com/knowttl/falcon-axi/issues/161)) ([98fbf5b](https://github.com/knowttl/falcon-axi/commit/98fbf5b8f4cc51065fdaad0b37f52dc5cda80c35))


### Bug Fixes

* broaden Node support and align the toolchain ([#163](https://github.com/knowttl/falcon-axi/issues/163)) ([0a58366](https://github.com/knowttl/falcon-axi/commit/0a5836608891c5ef1b796c34a2a34c5a788d799f))

## [1.0.0-rc.3](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.0-rc.2...npm-v1.0.0-rc.3) (2026-11-02)


### Bug Fixes

* correct CLI identifier recovery and continuation guidance ([#155](https://github.com/knowttl/falcon-axi/issues/155)) ([904c161](https://github.com/knowttl/falcon-axi/commit/904c161b4a3adf8ae45cfe9f0168091ab2287ca5))
* preserve JSON numeric lexemes before rounding ([#151](https://github.com/knowttl/falcon-axi/issues/151)) ([7523f0f](https://github.com/knowttl/falcon-axi/commit/7523f0fdc11110b67bbe08df0ddd25b0969ac155))
* preserve partial disclosure for host history errors ([#154](https://github.com/knowttl/falcon-axi/issues/154)) ([648fcf1](https://github.com/knowttl/falcon-axi/commit/648fcf1bf915609553544de3aa3b0d312b64c10c))
* restore Python-compatible nested cursor serialization ([#153](https://github.com/knowttl/falcon-axi/issues/153)) ([9336c9c](https://github.com/knowttl/falcon-axi/commit/9336c9c95f9ec75b1aaa46ba170a22348ba55bd4))

## [1.0.0-rc.2](https://github.com/knowttl/falcon-axi/compare/npm-v1.0.0-rc.1...npm-v1.0.0-rc.2) (2026-11-02)


### Bug Fixes

* clarify RTR execution opt-in guidance and refusal behavior ([#149](https://github.com/knowttl/falcon-axi/issues/149)) ([3f27179](https://github.com/knowttl/falcon-axi/commit/3f27179b4ac710ef9d4fe5ad2917d7ad856685bf))
* make installed session hooks independent of PATH ([#146](https://github.com/knowttl/falcon-axi/issues/146)) ([4f75533](https://github.com/knowttl/falcon-axi/commit/4f75533de61b8f678b3616781c138685d72c551e))
* validate host IDs and improve audit and search error guidance ([#148](https://github.com/knowttl/falcon-axi/issues/148)) ([fb1cd6e](https://github.com/knowttl/falcon-axi/commit/fb1cd6eef3932cb7870f491626fbedff4c63812a))

## [0.9.0](https://github.com/knowttl/falcon-axi/compare/v0.8.4...v0.9.0) (2026-10-31)


### Features

* add bounded hostname lookup for host history ([#97](https://github.com/knowttl/falcon-axi/issues/97)) ([eae2ba8](https://github.com/knowttl/falcon-axi/commit/eae2ba801a3bcf39b2b13b4fc3799e1ee3e05e44))


### Bug Fixes

* preserve running search IDs when wait deadlines expire ([#93](https://github.com/knowttl/falcon-axi/issues/93)) ([5a4f626](https://github.com/knowttl/falcon-axi/commit/5a4f626e580687e943b698d648bb6991b1644f5b))

## [0.8.4](https://github.com/knowttl/falcon-axi/compare/v0.8.3...v0.8.4) (2026-10-30)


### Bug Fixes

* preserve diagnostics for invalid Falcon responses ([#91](https://github.com/knowttl/falcon-axi/issues/91)) ([41354ab](https://github.com/knowttl/falcon-axi/commit/41354abe45f8ff0e03b823ccc0b4aaf033b6062e))
* reject malformed Falcon resource envelopes ([#89](https://github.com/knowttl/falcon-axi/issues/89)) ([2a9aaac](https://github.com/knowttl/falcon-axi/commit/2a9aaac0610cf224726921639592448372f67392))


### Documentation

* enforce canonical test quality rules ([#92](https://github.com/knowttl/falcon-axi/issues/92)) ([58760e8](https://github.com/knowttl/falcon-axi/commit/58760e8ae39c87d980a43527e68f9ba504e2d31e))

## [0.8.3](https://github.com/knowttl/falcon-axi/compare/v0.8.2...v0.8.3) (2026-10-30)


### Bug Fixes

* collect RTR output chunks and verify cat completeness ([#87](https://github.com/knowttl/falcon-axi/issues/87)) ([8169e80](https://github.com/knowttl/falcon-axi/commit/8169e80b5bf8bf0d897245ebf744a0c28b933189))

## [0.8.2](https://github.com/knowttl/falcon-axi/compare/v0.8.1...v0.8.2) (2026-10-28)


### Bug Fixes

* align CLI descriptions and reorganize user documentation ([#82](https://github.com/knowttl/falcon-axi/issues/82)) ([62ad887](https://github.com/knowttl/falcon-axi/commit/62ad887b8d60166f23c6604a1ac1b83b6cf9740c))
* guide agents directly into bounded investigations ([#85](https://github.com/knowttl/falcon-axi/issues/85)) ([a3e2500](https://github.com/knowttl/falcon-axi/commit/a3e2500c99a1563d2803144c9453317c49ed5f53))

## [0.8.1](https://github.com/knowttl/falcon-axi/compare/v0.8.0...v0.8.1) (2026-10-28)


### Bug Fixes

* collect remaining RTR output chunks ([#80](https://github.com/knowttl/falcon-axi/issues/80)) ([0d18970](https://github.com/knowttl/falcon-axi/commit/0d18970cb0a587c056fa68224278cc33fcc08299))

## [0.8.0](https://github.com/knowttl/falcon-axi/compare/v0.7.5...v0.8.0) (2026-10-27)


### Features

* **cli:** validate CQL structure before starting searches ([#78](https://github.com/knowttl/falcon-axi/issues/78)) ([21163ad](https://github.com/knowttl/falcon-axi/commit/21163ad75b080ea573df6bdf618abe9281816033))

## [0.7.5](https://github.com/knowttl/falcon-axi/compare/v0.7.4...v0.7.5) (2026-10-27)


### Bug Fixes

* improve NG-SIEM search diagnostics ([#76](https://github.com/knowttl/falcon-axi/issues/76)) ([5d0c1ba](https://github.com/knowttl/falcon-axi/commit/5d0c1ba1e95ce46161a549bcd019a90c714efeec))

## [0.7.4](https://github.com/knowttl/falcon-axi/compare/v0.7.3...v0.7.4) (2026-10-27)


### Bug Fixes

* preserve application inventory fields and host details (TD-017) ([#74](https://github.com/knowttl/falcon-axi/issues/74)) ([48b1237](https://github.com/knowttl/falcon-axi/commit/48b123713b4c1e63ada2fd26f116de50acfd5266))

## [0.7.3](https://github.com/knowttl/falcon-axi/compare/v0.7.2...v0.7.3) (2026-10-27)


### Bug Fixes

* clarify parsed_query guidance in search status ([#72](https://github.com/knowttl/falcon-axi/issues/72)) ([5d1accd](https://github.com/knowttl/falcon-axi/commit/5d1accdd0c23819cbac15f218024d370b4ea9605))

## [0.7.2](https://github.com/knowttl/falcon-axi/compare/v0.7.1...v0.7.2) (2026-10-23)


### Bug Fixes

* limit the RTR command set to commands the API accepts and record per-platform availability ([#71](https://github.com/knowttl/falcon-axi/issues/71)) ([a480ffd](https://github.com/knowttl/falcon-axi/commit/a480ffd3409bcecc1d06ec920e1822c8a51ad773))
* name the command when Falcon rejects an RTR command as not found ([#69](https://github.com/knowttl/falcon-axi/issues/69)) ([91551b8](https://github.com/knowttl/falcon-axi/commit/91551b8abfaf8fb9bc2a435f58fb3a9610805494))

## [0.7.1](https://github.com/knowttl/falcon-axi/compare/v0.7.0...v0.7.1) (2026-10-23)


### Bug Fixes

* remove the console-only help command from the RTR command set ([#65](https://github.com/knowttl/falcon-axi/issues/65)) ([682cf37](https://github.com/knowttl/falcon-axi/commit/682cf3761adfb7afd087604d0d68945cd0612bfb))
* return the output of a completed RTR command whose final status omits sequence_id ([#64](https://github.com/knowttl/falcon-axi/issues/64)) ([4c7c832](https://github.com/knowttl/falcon-axi/commit/4c7c8321dc1b355421cdf0074dab5ed1d035192f))


### Documentation

* teach the skill how to run RTR commands and read their results ([#67](https://github.com/knowttl/falcon-axi/issues/67)) ([7b82e20](https://github.com/knowttl/falcon-axi/commit/7b82e203b3819972cc1b3165377bc613c93dec2c))

## [0.7.0](https://github.com/knowttl/falcon-axi/compare/v0.6.0...v0.7.0) (2026-10-23)


### Features

* add bounded MalQuery exact and fuzzy searches ([#61](https://github.com/knowttl/falcon-axi/issues/61)) ([067d607](https://github.com/knowttl/falcon-axi/commit/067d6070c9d48357eaea6413deb652bad3518aed))
* add Device Control policy USB details ([#58](https://github.com/knowttl/falcon-axi/issues/58)) ([e1773ac](https://github.com/knowttl/falcon-axi/commit/e1773acc92a68d70ba2ebd574739f4085c163992))
* add existing sandbox report lookup ([#55](https://github.com/knowttl/falcon-axi/issues/55)) ([62c9089](https://github.com/knowttl/falcon-axi/commit/62c90897ef232e5fe93d3e2c14c8f8680ffa6f86))
* add host USB activity searches ([#59](https://github.com/knowttl/falcon-axi/issues/59)) ([f2650b0](https://github.com/knowttl/falcon-axi/commit/f2650b0987c99bb8cb50ec340f86d7c7cd1b9422))
* add MalQuery metadata and quota commands ([#60](https://github.com/knowttl/falcon-axi/issues/60)) ([f4d0794](https://github.com/knowttl/falcon-axi/commit/f4d0794eab01d5cb12760f68839dd899f73f2e6c))
* add process details and investigation pivots ([#51](https://github.com/knowttl/falcon-axi/issues/51)) ([106b941](https://github.com/knowttl/falcon-axi/commit/106b94190f9c2bbf3c7dcfb0216eb09e146b1f6a))
* add read-only FileVantage change history ([#57](https://github.com/knowttl/falcon-axi/issues/57)) ([9d4fab5](https://github.com/knowttl/falcon-axi/commit/9d4fab5f0ee718b43207821dc59ae1d9caab7ea9))
* add ThreatGraph process tree investigation ([#54](https://github.com/knowttl/falcon-axi/issues/54)) ([1387d46](https://github.com/knowttl/falcon-axi/commit/1387d465c9762e47cac471ef6292d7b08761e0f4))

## [0.6.0](https://github.com/knowttl/falcon-axi/compare/v0.5.1...v0.6.0) (2026-10-23)


### Features

* add guarded RTR read-only execution core ([#48](https://github.com/knowttl/falcon-axi/issues/48)) ([a6b7e6b](https://github.com/knowttl/falcon-axi/commit/a6b7e6b3072ba6c8a71421a2b56031baeb134526))
* add read-only RTR session and audit history commands ([#47](https://github.com/knowttl/falcon-axi/issues/47)) ([5a40e69](https://github.com/knowttl/falcon-axi/commit/5a40e694e674eb41736060012cdc64bf04c1f443))
* **cli:** expose guarded read-only RTR command execution ([#50](https://github.com/knowttl/falcon-axi/issues/50)) ([c7203d0](https://github.com/knowttl/falcon-axi/commit/c7203d03b27089779952a6fbf96919d4b1bd058b))
* **falcon_axi:** add detection process lineage view ([#49](https://github.com/knowttl/falcon-axi/issues/49)) ([085ea6d](https://github.com/knowttl/falcon-axi/commit/085ea6d95b3de1fc7e0acfa0f04b3f6997992e30))


### Documentation

* define guarded read-only RTR design and rollout ([#45](https://github.com/knowttl/falcon-axi/issues/45)) ([efe7efc](https://github.com/knowttl/falcon-axi/commit/efe7efcf897d01431107ebad86621283d56ce32f))

## [0.5.1](https://github.com/knowttl/falcon-axi/compare/v0.5.0...v0.5.1) (2026-10-22)


### Bug Fixes

* support group help and bounded search polling ([#43](https://github.com/knowttl/falcon-axi/issues/43)) ([84fde6b](https://github.com/knowttl/falcon-axi/commit/84fde6b2df1ae4b3b603db9fe56ab266c1ee653c))

## [0.5.0](https://github.com/knowttl/falcon-axi/compare/v0.4.1...v0.5.0) (2026-10-19)


### Features

* add bounded pagination walks to list commands ([#22](https://github.com/knowttl/falcon-axi/issues/22)) ([72b5e77](https://github.com/knowttl/falcon-axi/commit/72b5e77c2aae3360a9002393cdc2009f996cd3bb))
* add cloud inventory and posture read commands ([#33](https://github.com/knowttl/falcon-axi/issues/33)) ([6a12848](https://github.com/knowttl/falcon-axi/commit/6a1284875e0fee00683751d3ec0fedf3bf7baeee))
* add detection severity summary ([#14](https://github.com/knowttl/falcon-axi/issues/14)) ([fd5b316](https://github.com/knowttl/falcon-axi/commit/fd5b316a400465588588e03830afbc0cf703394a))
* add Falcon Intelligence actor and report commands ([#19](https://github.com/knowttl/falcon-axi/issues/19)) ([82a1529](https://github.com/knowttl/falcon-axi/commit/82a1529f8880d239a57ac6a4e2e2776f1c661f14))
* add Falcon Intelligence indicator commands ([#16](https://github.com/knowttl/falcon-axi/issues/16)) ([d6ad054](https://github.com/knowttl/falcon-axi/commit/d6ad05410f7f9917b6429e6f9ae5e791f3f64f41))
* add generated agent skill and home installation hint ([#13](https://github.com/knowttl/falcon-axi/issues/13)) ([e227137](https://github.com/knowttl/falcon-axi/commit/e22713775391c94ab0897e3a1cbbe32582ccc138))
* add per-command skill references and split golden fixtures ([#36](https://github.com/knowttl/falcon-axi/issues/36)) ([8723a8c](https://github.com/knowttl/falcon-axi/commit/8723a8cd60cbec4bd4d483089a637c1765859fdb))
* add setup commands and local session hooks ([#30](https://github.com/knowttl/falcon-axi/issues/30)) ([c0a1034](https://github.com/knowttl/falcon-axi/commit/c0a10347132672faa24d1a4c9e795f55a7d1fef5))
* **cli:** add fast version flags and refresh domain description ([#18](https://github.com/knowttl/falcon-axi/issues/18)) ([0ff408c](https://github.com/knowttl/falcon-axi/commit/0ff408c0277e5ed53349c7c8f8de983ba78c644e))
* **cli:** add field selection to detection and host lists ([#31](https://github.com/knowttl/falcon-axi/issues/31)) ([60d61de](https://github.com/knowttl/falcon-axi/commit/60d61de69636900aeb06d6287da82ec495b4448f))
* land Falcon pieces batch 2 (t1, t2, t4, t5) ([#39](https://github.com/knowttl/falcon-axi/issues/39)) ([3ab766e](https://github.com/knowttl/falcon-axi/commit/3ab766e9a86d5b33ef8484dd156a643fb8d4ac9a))
* land Falcon pieces batch 3 (d9, d10, d11) ([#40](https://github.com/knowttl/falcon-axi/issues/40)) ([6fc8efc](https://github.com/knowttl/falcon-axi/commit/6fc8efc85dcc4bccb6ba1af29ddc35f8c7612866))
* land Falcon read domains batch 1 (d1, d5, d6, d7, d8) ([#37](https://github.com/knowttl/falcon-axi/issues/37)) ([0c313d1](https://github.com/knowttl/falcon-axi/commit/0c313d1a5a506356254f478b441f156797d03580))


### Documentation

* close design questions and record falcon-mcp parity ([#15](https://github.com/knowttl/falcon-axi/issues/15)) ([f69c42b](https://github.com/knowttl/falcon-axi/commit/f69c42b71b6932fbb5e6a4e205e31bc1af186230))
* refresh onboarding and generate command references ([#42](https://github.com/knowttl/falcon-axi/issues/42)) ([6a0c55c](https://github.com/knowttl/falcon-axi/commit/6a0c55c728e6c043ac75fb13382f3e6fdce1cce1))

## [0.4.1](https://github.com/knowttl/falcon-axi/compare/v0.4.0...v0.4.1) (2026-10-18)


### Bug Fixes

* **ci:** pin setup-uv to a released version in the publish job ([#10](https://github.com/knowttl/falcon-axi/issues/10)) ([7055755](https://github.com/knowttl/falcon-axi/commit/70557559c1e24a01cc1599ccf90fd37e6e8ac25e))

## [0.4.0](https://github.com/knowttl/falcon-axi/compare/v0.3.0...v0.4.0) (2026-10-18)


### Features

* adopt AXI credential profiles ([#7](https://github.com/knowttl/falcon-axi/issues/7)) ([055546c](https://github.com/knowttl/falcon-axi/commit/055546c5fff46e8eebb8c7487d3f602f0fc1f939))
* enable PyPI releases through GitHub Actions ([#8](https://github.com/knowttl/falcon-axi/issues/8)) ([bcbf4e2](https://github.com/knowttl/falcon-axi/commit/bcbf4e291f4928e01be0c9bf09a9b4b2ea4f9523))
