# CAPEC→ATT&CK 未解決レビュー分析と次方式の選定

## 範囲と位置付け

[`capec-attack-mappings.json`](capec-attack-mappings.json)の`unresolved` 221件から、
[`capec-attack-review-sampling.md`](capec-attack-review-sampling.md)の固定ルールで選んだ30件を、
同JSONに保存されたCAPECのDescription・Prerequisites・Execution Flow・親/兄弟CAPECと既存mappingを根拠にレビューした。
レビュー欄はCodexによるレビュー草案であり、ATT&CK候補と判定は最終的な人間承認を必要とする。
今回の記録は公式mappingを変更するものでも、補完結果を本実装するものでもない。

人間向けの正本は[`capec-attack-review.md`](capec-attack-review.md)である。

## 判定集計

| 判定 | 件数 | 割合 |
|---|---:|---:|
| `plausible` | 4 | 13.3% |
| `ambiguous` | 20 | 66.7% |
| `no_reasonable_candidate` | 6 | 20.0% |
| **合計** | **30** | **100.0%** |

候補を記載したのは次の4件だけである。IDは既存ローカル生成JSON内にも現れるものに限定し、今回のレビューによる新規mappingとは扱わない。

| CAPEC | 候補 | 根拠の要約 |
|---|---|---|
| CAPEC-28 Fuzzing | T1595 | 弱点発見のための能動的入力・観測。ローカルJSONではCAPEC-169にT1595の既存mappingがある。 |
| CAPEC-116 Excavation | T1595 | 対象を能動的にprobeして情報を得る。CAPEC-169の既存T1595と行為が近い。 |
| CAPEC-598 DNS Spoofing | T1557 | On/In-Path deviceによる悪性DNS応答。CAPEC-94のT1557、CAPEC-697のT1557.003が既存mappingとして存在する。 |
| CAPEC-621 Analysis of Packet Timing and Sizes | T1040 | 通信をinterceptしてpacket metadataを記録・分析。CAPEC-158/57/65にT1040の既存mappingがある。 |

## レビューから帰納した未接続理由カテゴリ

カテゴリはレビュー前に固定せず、30件の本文と機械欄を読み、主な未接続理由を一件一カテゴリで整理した。

| 理由カテゴリ | 件数 | 代表CAPEC | 観測 |
|---|---:|---|---|
| 入力脆弱性の実装・到達条件不足 | 14 | CAPEC-7, CAPEC-66, CAPEC-103, CAPEC-500, CAPEC-676 | SQL/Buffer/UI/WebViewなどの行為は読めるが、公開面・platform・最終影響・誘導先が不足し、ATT&CK IDを一意に選べない。 |
| 探索・脆弱性スキャン | 3 | CAPEC-28, CAPEC-116, CAPEC-261 | 能動probeやfuzzingは共通するが、CAPEC-261は脆弱性発見より情報漏えいが主目的で、同じ候補へ一律には寄せられない。 |
| なりすまし・社会工学の媒介不足 | 5 | CAPEC-12, CAPEC-194, CAPEC-410, CAPEC-420, CAPEC-424 | 人や識別子を欺く目的はあるが、メール・音声・対面・認証などの媒介と最終行為が不足している。 |
| 物理・旧式通信領域のスコープ差 | 5 | CAPEC-5, CAPEC-395, CAPEC-400, CAPEC-605, CAPEC-610 | 電話交換機、施設の電子錠、RFID、携帯無線などで、ローカルの既存mappingと安全に接続できるEnterprise上の具体行為がない。 |
| ネットワーク観測・位置付けの具体性 | 2 | CAPEC-598, CAPEC-621 | DNSの中間位置や通信metadataの観測は既存mappingと近いが、細分化された行為・目的は追加確認が必要である。 |
| 分析・準備行為 | 1 | CAPEC-190 | 実行ファイルのreverse engineeringは攻撃実行前の分析であり、兄弟の埋込みデータ取得mappingとは別行為である。 |
| **合計** | **30** |  |  |

### 30件から全221件へ一般化する際の限界

- 層化により希少な「到達」「親なし」「Flowあり/なし」を観測できる一方、30件の割合は221件の母比率を推定するための重み付け標本ではない。
- 選定はCAPEC本文の構造属性を均衡させたもので、CWE、CAPEC IDの年代、攻撃領域の完全な代表性は保証しない。
- レビューはCodex草案であり、`plausible` 4件も人間の最終承認前である。したがって、カテゴリ件数は観測された仮説であって確定ラベルではない。
- ローカルに存在する既存mappingは、CAPEC XMLに含まれる既存mappingの範囲であり、未掲載ATT&CK候補の不存在を証明しない。

## 次に最初に検証する補完方式

次Issueでは、**ローカルATT&CK本文への語彙検索（BM25等）に、CAPEC親・兄弟の既存mappingを候補priorとして加える制約付きretrieval**を最初に検証する。候補をtop-kで提示し、確信がない場合はabstainして人間承認へ回す。この小さな組み合わせを、CAPEC本文からATT&CK候補を生成する一方式として扱う。

### 選定理由

- 30件中20件は、SQL/Buffer/UI/WebViewや社会工学のように名前だけでは候補が広がるため、本文の語彙と親子・兄弟の既存mappingを同時に使わないと誤接続しやすい。
- 4件の`plausible`は、能動probe、DNSの中間位置、通信観測という本文の行為と、ローカル既存mappingの近接例の両方で説明できた。retrievalとgraph priorはこの根拠を再現しやすい。
- 5件は物理・旧式通信、1件は分析・準備行為であり、計6件をドメイン/行為境界を理由に棄却できる。候補を必ず出す方式より、abstentionを持つ方式がレビュー結果に合う。

### 評価指標とベースライン

- ベースラインは現行の公式mapping＋親CAPEC継承であり、全559件の`unresolved` 221件、CVE到達215件の`unresolved` 61件を補完しない。
- 人間承認済みレビュー集合を正解ラベルとし、top-1 precision、top-3 recall、候補提示率、abstain率、`no_reasonable_candidate`への誤候補率を測る。
- 30件では特に、4件のitem-level候補を正しくtop-3へ含めること、20件のambiguousで誤った断定をしないこと、6件のno-reasonableで候補を出さないことを最低限の受入条件にする。
- 全221件へ広げる段階では、カテゴリ別のprecision/recallと、到達/非到達・親あり/なし・Flowあり/なしの層別集計を併記する。

### 棄却した候補方式

- 親CAPEC継承だけの拡張: 現行分類ですでに実施済みで、なお221件が未解決である。
- グラフlink predictionだけ: 親子関係のないCAPECや物理・社会工学の項目に、構造だけから誤ったIDを付けるリスクが高い。
- unrestrictedなembedding/LLM候補生成: 本文が汎用的で複数影響を含む20件で、公開面やplatformの不足を埋めた推測を誘発し、監査可能な根拠を保ちにくい。
- 221件の一括手作業: 最終承認には必要だが、最初の補完方式としては再現性と比較可能な評価が不足する。

### 未解決リスク

- ローカルATT&CK本文の版・語彙・sub-technique粒度に依存し、CAPEC XMLの次版で名称や親子関係が変わる可能性がある。
- 親/兄弟mappingをpriorにすると、既存mappingの誤りや古さを候補へ伝播する。
- top-k候補の提示は人間の確認負荷を下げるが、レビュー承認なしにSystem Model、Detection、Sigmaへ接続してはならない。
- 次Issueでは、今回の4件を確定正解とみなさず、人間承認後に評価用ラベルへ昇格させる。
