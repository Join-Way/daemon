# Changelog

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
