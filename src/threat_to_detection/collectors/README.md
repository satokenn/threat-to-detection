# collectors

外部の脆弱性・脅威情報源からデータを取得し、共通モデルへ正規化します。

現在は`nvd.py`がNVD CVE API 2.0に、`capec.py`がCAPEC公式XMLのダウンロード・解析に対応しています。NVDのAPIキーは`NVD_API_KEY`から読み込み、レスポンスは`data/cache/nvd/`にキャッシュします。CAPEC XMLは取得先を指定してローカルへ保存できます。

`attack.py`はMITRE ATT&CK EnterpriseのSTIX JSONをダウンロード・解析します。Attack PatternのCAPEC外部参照とTacticを抽出します。
Detection StrategyとAnalyticの`detects`関係、Data Component、ログソース、可変フィールドも正規化します。対応する検知情報がないTechniqueは空のタプルを返します。

通信を伴うテストは、HTTPレスポンスをfixtureまたは差し替え可能な openerで再現します。テストから実際のNVD APIを呼び出しません。

`select-cves`はNVDの公開日を90日単位の窓に分けて候補集合を取得し、Rejectedと分類不能な
レコードを除外した後、固定seedで7カテゴリから各6件を抽出します。候補集合と選定結果は
評価用JSONへ保存します。

`analyze`ではfixtureまたはキャッシュを優先し、既定でネットワークへ接続しません。不足データの取得は`--online`、キャッシュの強制更新は`--refresh`で明示します。取得モード、URL、リリース、raw SHA-256、正規化・除外条件は分析結果へ保存されます。

CAPECの配布データは公式ダウンロードページから取得します。分析の再現性を確保するため、
`data/capec/capec-3.9.xml`に公式XMLの固定スナップショットを保持しています。
最新データへ更新する場合は`--online`または`--refresh`を明示し、テストでは
`tests/fixtures/capec/`の最小XMLを使います。

公式配布ページ: https://capec.mitre.org/data/downloads
