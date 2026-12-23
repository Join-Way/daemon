# Changelog

## [0.4.0](https://github.com/Join-Way/daemon/compare/v0.3.0...v0.4.0) (2026-12-23)


### Features

* **agent:** read listening ports from /proc/net ([4f3c5ef](https://github.com/Join-Way/daemon/commit/4f3c5ef2041317609255bfe315680ea6177e7ea1))
* **agent:** report source packages and the os-release ID ([0c1784e](https://github.com/Join-Way/daemon/commit/0c1784ed6e9cecd82f575e9f1caea4c780942356))
* **agent:** send listening ports when they change and with the inventory ([2a81a7f](https://github.com/Join-Way/daemon/commit/2a81a7f3d8f75328c692975b6d34d9c7a1f7114c))
* **api:** let a heartbeat carry the listening ports ([8cd9079](https://github.com/Join-Way/daemon/commit/8cd90799ee0177981c300a6674ebcbe0d8c1d531))
* **api:** list a host's listening ports and mark one as expected ([12e4ca5](https://github.com/Join-Way/daemon/commit/12e4ca5ed694249e28dcfd3aa75fed89cf152c2e))
* match installed packages against known vulnerabilities ([00f23be](https://github.com/Join-Way/daemon/commit/00f23bebcc41f9f8aca427c3948e6b327757d363))
* serve vulnerability findings grouped by source package ([f93efde](https://github.com/Join-Way/daemon/commit/f93efdefaeaf99b3f1b56276ebeece1fe488ac0f))
* **server:** add an OSV API client ([e5fcdf6](https://github.com/Join-Way/daemon/commit/e5fcdf6f050f6b7a0698c73bbe8373d96c72ddab))
* **server:** add the vulnerability API contract and keep source packages ([c0c17a2](https://github.com/Join-Way/daemon/commit/c0c17a23eb768a537aea00041d1af3124521c6a5))
* **server:** alert on exploited vulnerabilities that have a fix ([81ee3e7](https://github.com/Join-Way/daemon/commit/81ee3e75e56760f3697175808078e2d12794bb95))
* **server:** build the command that fixes vulnerable packages ([7cac9a7](https://github.com/Join-Way/daemon/commit/7cac9a70245b2b76e131d291ef2bdaf2610c8233))
* **server:** download the CISA KEV catalog ([998fd43](https://github.com/Join-Way/daemon/commit/998fd43379c4207b3b1bb9849edb39a8c6d6e8f9))
* **server:** keep each host's listening ports ([a5187b3](https://github.com/Join-Way/daemon/commit/a5187b314b220625d1ce168f982269a75e007461))
* **server:** read what an OSV record says about a package ([8707df0](https://github.com/Join-Way/daemon/commit/8707df04d5c6db1b9a94e789650e3cb332d89e62))
* **server:** scan hosts against OSV and CISA KEV ([d48487f](https://github.com/Join-Way/daemon/commit/d48487f6ab70aef6909a9b8c047a5bb1f87184e3))
* **server:** store vulnerability findings and scan state ([0b9ee44](https://github.com/Join-Way/daemon/commit/0b9ee447418d6d5940983e38269f818d5f659b1f))
* **server:** turn installed packages into OSV queries ([1497cbb](https://github.com/Join-Way/daemon/commit/1497cbbe500f2184d590ca5d22af2227ef272bad))
* **server:** warn about new listening ports ([e30f082](https://github.com/Join-Way/daemon/commit/e30f0821fed179072b27e84f1057c782e66350ee))
* show listening ports and warn about new ones ([6d5a1cc](https://github.com/Join-Way/daemon/commit/6d5a1cca26d87fe294737a09197774efe4828449))
* **web:** call exploited vulnerabilities critical only when they have a fix ([6b0cd1f](https://github.com/Join-Way/daemon/commit/6b0cd1f97772146d346c79fbbf08e3eabc778e3a))
* **web:** filter and describe vulnerable source packages ([ed14f92](https://github.com/Join-Way/daemon/commit/ed14f92a0f6635f14a5f928db32022cb35872028))
* **web:** list exploited vulnerabilities in what needs attention ([5aa95b9](https://github.com/Join-Way/daemon/commit/5aa95b9f462975e3722599be4a3a538adb5143f3))
* **web:** list new listening ports in what needs attention ([be1fbf6](https://github.com/Join-Way/daemon/commit/be1fbf65bc7f6a20cdd2eae4e37eb88002a6c3ba))
* **web:** open a package to read its vulnerabilities page by page ([7035762](https://github.com/Join-Way/daemon/commit/70357626146408d5bf06ca55c742e59129f58c00))
* **web:** show a server's known vulnerabilities ([553b986](https://github.com/Join-Way/daemon/commit/553b986b08cd80e8be9c9cd4feb88b7fea92741a))
* **web:** show a server's listening ports and mark them as expected ([7e7336a](https://github.com/Join-Way/daemon/commit/7e7336a23ccb4d4a8533ccc54889ac12b3a14b82))
* **web:** show exploited and critical counts in the fleet table ([b4ebd2c](https://github.com/Join-Way/daemon/commit/b4ebd2c75b5c78aae8dbe5916ad9ddf85abe5909))
* **web:** show vulnerabilities as one row per package to update ([2e0f1a5](https://github.com/Join-Way/daemon/commit/2e0f1a54f5ae2e2a73064f354b1162f956c80984))


### Bug Fixes

* **agent:** add the basic form of a request for an older server ([262c920](https://github.com/Join-Way/daemon/commit/262c92072f6348bf7c384aa9c62f2214f8c3d1ce))
* **agent:** keep reporting to a server older than the agent ([b43db8a](https://github.com/Join-Way/daemon/commit/b43db8a1d831c591764fc15d75b7107ed14953ef))
* **agent:** keep reporting to a server older than the agent ([3b16e69](https://github.com/Join-Way/daemon/commit/3b16e699c4f5479ef041e9e661a56d32583453a7))
* keep Alpine kernel findings until the reboot, and say when the kernel was left out ([5b16dcc](https://github.com/Join-Way/daemon/commit/5b16dccaafe6a0da46ad614421fc5e43a5b56419))
* say when the list of exploited vulnerabilities was never loaded ([b8d85cd](https://github.com/Join-Way/daemon/commit/b8d85cdb50a40a4161c7873aeab992a8c5e69dd3))
* **server:** call a release without OSV records unsupported ([1a7fc25](https://github.com/Join-Way/daemon/commit/1a7fc2555883862fb38e6135601a74361b1e9c30))
* **server:** do not count jQuery in gcc's docs as exploited ([4e4861e](https://github.com/Join-Way/daemon/commit/4e4861eee09e648d079f24925548eeb72e0314a4))
* **server:** do not offer a fix from another RPM module stream ([0206752](https://github.com/Join-Way/daemon/commit/02067523e8981dff6b0fe8bdf089a98385c251c8))
* **server:** hold new offline alerts after downtime or sleep ([77dd14f](https://github.com/Join-Way/daemon/commit/77dd14fc4fc84708b453f6c8f1506f5b76937b56))
* **server:** hold new site down alerts after downtime or sleep ([ecb2c6f](https://github.com/Join-Way/daemon/commit/ecb2c6fa96c96da5f3256ae1fceaef57cb903853))
* **server:** keep the failure backoff and a minimum interval between scans ([87b14fa](https://github.com/Join-Way/daemon/commit/87b14fa0e957bac3e0a74ebd0f71170c1b20f6d1))
* **server:** limit what one host can make the scanner do ([9dfa71c](https://github.com/Join-Way/daemon/commit/9dfa71c732b5ab6c63dd24870dfc1e2c7170cff8))
* **server:** no false offline alerts after sleep or downtime ([5aa4468](https://github.com/Join-Way/daemon/commit/5aa44687b86137d14c173d883fcf068db35b7319))
* **server:** refuse package names apt would read as a removal ([0ebfadb](https://github.com/Join-Way/daemon/commit/0ebfadb70eeca1e31e0e82c0b1bdd1f75e5d94a9))
* **server:** say when a late message's event happened ([4f74cb9](https://github.com/Join-Way/daemon/commit/4f74cb9d5b467c6a1695f66b4643aa7aa17a8fbe))
* **server:** send alert messages in order and say when they are late ([a8a41d1](https://github.com/Join-Way/daemon/commit/a8a41d1595a158637e9571d87278ca1ca30fb8ba))
* **server:** send the messages of one alert in order ([09a9486](https://github.com/Join-Way/daemon/commit/09a948650a8dad6ed305653b0c6aa312ae78bdaf))
* **server:** wait as Telegram asks and give up refused messages ([9d8102f](https://github.com/Join-Way/daemon/commit/9d8102f5b97d4ecd494e93adde0c34fbaa2bc205))
* **web:** count a port once in what needs attention ([2f44e80](https://github.com/Join-Way/daemon/commit/2f44e80dd37d1997c507bb45e9c287eac40d6a82))
* **web:** say how current the list of listening ports is ([5012096](https://github.com/Join-Way/daemon/commit/5012096b0a1ff5489edad85ba0b707b4f7580b89))
* **web:** say in full that filtered findings are not shown ([392058f](https://github.com/Join-Way/daemon/commit/392058fabfc9e5bbca93f57edf8d2a566bcccb3a))
* **web:** say that some UDP ports are left out ([d2e41ae](https://github.com/Join-Way/daemon/commit/d2e41ae985c1d90dd5d410464efa1987cc2a7a5f))

## [0.3.0](https://github.com/Join-Way/daemon/compare/v0.2.0...v0.3.0) (2026-12-17)


### Features

* **api:** add 429 to operations that check a shared token ([4b0df44](https://github.com/Join-Way/daemon/commit/4b0df44428b488487b28fb36d83613054cfed47c))
* **api:** add disk_usage to AlertOut kind enum ([1861362](https://github.com/Join-Way/daemon/commit/18613625293ce1f0ec460c5f0686c531fb14ec11))
* **server:** add a limiter for wrong secrets per client address ([811c123](https://github.com/Join-Way/daemon/commit/811c12304165d02c0eb7446f0c7cd95b2cde0c72))
* **server:** alert on high disk usage with Telegram notifications ([72727d5](https://github.com/Join-Way/daemon/commit/72727d54c380fdd2e75de26507ccec8598eb7dd6))
* **server:** limit wrong admin and enrollment tokens ([30184fc](https://github.com/Join-Way/daemon/commit/30184fc2b374bb43aa35443fe8b87261970affe6))
* **server:** limit wrong admin and enrollment tokens per address ([5eb6884](https://github.com/Join-Way/daemon/commit/5eb6884f3002cbafd23465ae2c496dbbf2d5720a))
* **web:** add alert history view, disk alert details, and unit tests ([7e2f6f9](https://github.com/Join-Way/daemon/commit/7e2f6f971a9936f0e869cda1187d7ffe3b1f4ca4))
* **web:** tell when there were too many sign-in attempts ([5dcfee7](https://github.com/Join-Way/daemon/commit/5dcfee7ef7278625a203b525d7f7d4f51765c925))


### Bug Fixes

* **server:** add hysteresis to disk alerts and judge only reporting hosts ([3a77ed5](https://github.com/Join-Way/daemon/commit/3a77ed5425a4d309bc98cf2bacabdff238099108))
* **web:** show disk item from the server's open alert ([c17d20b](https://github.com/Join-Way/daemon/commit/c17d20ba6854a33bb7d6afec83c76abc362326d6))

## [0.2.0](https://github.com/Join-Way/daemon/compare/v0.1.0...v0.2.0) (2026-12-14)


### Features

* **agent:** convert update reports to the wire format within its limits ([0cec4bc](https://github.com/Join-Way/daemon/commit/0cec4bc0b04ed617ba9ffcb9c22fa661eaeb0b46))
* **agent:** keep exit codes and run commands in the C locale ([c9c85ae](https://github.com/Join-Way/daemon/commit/c9c85aedd646aa860c87269a061e99ff65cf2fc5))
* **agent:** parse pending updates from apt, dnf and apk ([ff2445c](https://github.com/Join-Way/daemon/commit/ff2445c43069f8754cd8488b0f14f021e42c8bcb))
* **agent:** read pending updates with the host's package manager ([e6d9e58](https://github.com/Join-Way/daemon/commit/e6d9e586816665556ab52774c3cacb57f3b37f59))
* **agent:** send pending updates and reboot state with the inventory ([fc4bc61](https://github.com/Join-Way/daemon/commit/fc4bc61badf33f76782b1be9454ff1c898b10786))
* **agent:** send the inventory early when packages change ([77d6ee3](https://github.com/Join-Way/daemon/commit/77d6ee32c202894cc67add278ab9ae1bacaaa21e))
* **agent:** tell whether the host waits for a reboot ([2b2f93a](https://github.com/Join-Way/daemon/commit/2b2f93a51ced483f5d23eda00199eb3dcf4f53b3))
* **api:** accept update reports and serve one server's details ([c5ef465](https://github.com/Join-Way/daemon/commit/c5ef46512988678a69c7b4a8010ad1a6ec58737f))
* **api:** add fleet sparklines from the metric rollups ([a5ec2b6](https://github.com/Join-Way/daemon/commit/a5ec2b6b436713695f5c2645a8ff1af651bcf9e1))
* **api:** report package manager, oldest security update and reboot age per agent ([2fb8aa2](https://github.com/Join-Way/daemon/commit/2fb8aa2d3658bef6abf7cd52e63003177069afc0))
* **api:** serve an agent's metric history for charts ([67d5c8a](https://github.com/Join-Way/daemon/commit/67d5c8a6f97266fb6516a4ae4ed9787227e3cc38))
* **server:** add 5-minute and 1-hour metric rollup tables ([748548f](https://github.com/Join-Way/daemon/commit/748548f7e038e89f95ec1c62134bc88719bb0ef6))
* **server:** add idempotent metric rollup queries ([e380526](https://github.com/Join-Way/daemon/commit/e380526715e8ceb4e387fa6449d6dd2a810722b6))
* **server:** add queries for pending updates and package history ([38bc590](https://github.com/Join-Way/daemon/commit/38bc590cb1d11deccac4f0eef8ba0f04ef38ed73))
* **server:** add queries that read one agent's metric history ([d990d68](https://github.com/Join-Way/daemon/commit/d990d688e03e86cb400f146adea80500c873dfbd))
* **server:** alert on security updates and reboots left pending ([8682fff](https://github.com/Join-Way/daemon/commit/8682fff6cfeaab2bcff96723d111ff2810eb12eb))
* **server:** drop rollups past their retention ([2bf51e9](https://github.com/Join-Way/daemon/commit/2bf51e9ddaabbbfc8ccd1ca1a5e49f259172bcdb))
* **server:** flag updates that raise the major version ([3906772](https://github.com/Join-Way/daemon/commit/3906772f53af1b3c349fa79fddfb7a0905e831d4))
* **server:** keep inventory events for a year ([5763271](https://github.com/Join-Way/daemon/commit/57632711cbd4f6eb044d9d64d26fdbd34ad9f938))
* **server:** roll up closed metric buckets from a watermark ([0ae90ec](https://github.com/Join-Way/daemon/commit/0ae90ec75328a664accececdc6cb1a03b34db404))
* **server:** run metric rollups every five minutes ([522265c](https://github.com/Join-Way/daemon/commit/522265c032ffe85e5d6ba9cf94c619cecdf9eae5))
* **server:** store pending updates and reboot status ([dd132c5](https://github.com/Join-Way/daemon/commit/dd132c5edc9539d9f352739bf35e5c1ab23c3786))
* **server:** word the update and reboot alerts in English and Russian ([85487b7](https://github.com/Join-Way/daemon/commit/85487b76c6d72f5c2d0ecdc1a5981d8cd60cca93))
* **web:** add a page per server with its pending updates ([b6864b4](https://github.com/Join-Way/daemon/commit/b6864b438ffe9ab793f8654c24d602a18faee49a))
* **web:** add a sparkline and the fleet history call ([63c9cb2](https://github.com/Join-Way/daemon/commit/63c9cb29c04602d95430a6833cdc5b0e61112107))
* **web:** add API calls for one server's details, packages and charts ([ee30362](https://github.com/Join-Way/daemon/commit/ee303625245553700629d530c3b3cb8192dc9e2d))
* **web:** add the fleet stats strip ([0dec022](https://github.com/Join-Way/daemon/commit/0dec0220f926855129337778584fd18f1a778c17))
* **web:** add the numbered list of things to fix ([f2c6fdb](https://github.com/Join-Way/daemon/commit/f2c6fdba49a543ae93786333bfa7e70ea66eb625))
* **web:** app shell with a logo, link navigation and a live indicator ([0fa6401](https://github.com/Join-Way/daemon/commit/0fa64015034f3f00d46f7d0d27bc5651a7767f13))
* **web:** chart a server's load, memory and disk over time ([3a5442b](https://github.com/Join-Way/daemon/commit/3a5442beeae288bcb60e0ae1d289890fd22c2433))
* **web:** derive what needs attention from agents, alerts and checks ([4d50c0c](https://github.com/Join-Way/daemon/commit/4d50c0c1dd2ba7003b71b03b62ca7f9f5138301c))
* **web:** graphite dark theme and matching light tokens ([af5a360](https://github.com/Join-Way/daemon/commit/af5a36010df02e7470ba90cf63edd13d1ebf85eb))
* **web:** list a server's packages and their changes on its page ([4f6e17a](https://github.com/Join-Way/daemon/commit/4f6e17a1242e4ee9270b62cbbe7beebe84889063))
* **web:** open the servers screen on what needs attention ([1917fc5](https://github.com/Join-Way/daemon/commit/1917fc59c5c1e087494da72c54068176a8476833))
* **web:** show pending updates in the server list and link each server ([7e5fe66](https://github.com/Join-Way/daemon/commit/7e5fe66615e971931f6773b6ab5a388445dd5867))
* **web:** show the first 50 pending updates, then Show all ([be2a192](https://github.com/Join-Way/daemon/commit/be2a192f443f0073c96a8485df8498612a6d23b4))
* **web:** switch between system, dark and light themes ([107a3f4](https://github.com/Join-Way/daemon/commit/107a3f4fa8b3172035a09ea5fd4cf395fad49ba4))


### Bug Fixes

* **deploy:** pass alert thresholds through docker compose ([afcab7e](https://github.com/Join-Way/daemon/commit/afcab7e554853c6445c3048c7151bee08d23781b))
* **server:** report the security count as unknown for apk hosts ([66a030a](https://github.com/Join-Way/daemon/commit/66a030a40a8436825aaee73cc80a6a4a0463e5d8))
* **server:** stop flagging routine 0.x and counter bumps as major ([0196f9f](https://github.com/Join-Way/daemon/commit/0196f9f2a6fb15744307ec9781bcbcda3c098a4c))
* **web:** do not ligate monospace text ([d33d2fd](https://github.com/Join-Way/daemon/commit/d33d2fd9438d5c706ae73b3545dd33aa352b3220))
* **web:** draw a lone chart point as a round 8px dot ([06f897b](https://github.com/Join-Way/daemon/commit/06f897bd47beab595a537d8fbdb1615506804bbf))
* **web:** keep the chart reference label clear of the caption ([244944d](https://github.com/Join-Way/daemon/commit/244944d00ebf15003c1110388619d88b84882523))
* **web:** label the security update and reboot alerts ([4186539](https://github.com/Join-Way/daemon/commit/4186539c312acf9cccd01c6cf3978fda87984662))
* **web:** list silent servers as one item ([c15ee7c](https://github.com/Join-Way/daemon/commit/c15ee7c0a7c5d99d7e716eab3ca4faf0abc55e54))
* **web:** suggest yum, not dnf, to hosts that use yum ([38de800](https://github.com/Join-Way/daemon/commit/38de800438cea417d1c3335839d7a670b2bd36fd))
