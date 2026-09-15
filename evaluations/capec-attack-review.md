# CAPEC→ATT&CK 未解決レビュー

表ではなく、1件ずつ確認できる形式にしています。各項目の攻撃内容、判断、確認ポイント、公式URLを順番に読めるようにするためです。

これは未解決221件から層化して選んだ30件のCodexレビュー草案です。人間による最終承認が必要です。公式mappingと機械判定は変更していません。公式CAPECの英語原文は[CAPEC XML](../data/capec/capec-3.9.xml)と[mapping JSON](capec-attack-mappings.json)で確認できます。

## CAPEC-5 ブルーボクシング

- 公式CAPEC: [CAPEC-5](https://capec.mitre.org/data/definitions/5.html)
- 攻撃内容: 古い電話交換機・回線で監督信号を偽装し、回線の制御を奪う攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-220 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 物理・旧式通信領域のスコープ差。既存mappingから安全な候補を特定できない。
- 確認ポイント: 現行ITではなく旧式電話設備が対象か確認する。

## CAPEC-7 ブラインドSQLインジェクション

- 公式CAPEC: [CAPEC-7](https://capec.mitre.org/data/definitions/7.html)
- 攻撃内容: エラーを見せないSQL処理へ条件を入力し、応答から脆弱性やDB情報を推測する攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-66 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。SQLの入力脆弱性は明確だが、公開面と最終影響が不足している。
- 確認ポイント: 公開サービスか、情報取得・変更・削除のどれか確認する。

## CAPEC-10 環境変数を介したバッファオーバーフロー

- 公式CAPEC: [CAPEC-10](https://capec.mitre.org/data/definitions/10.html)
- 攻撃内容: 環境変数に過大な値を入れてバッファをあふれさせ、クラッシュやコード実行を狙う攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-100 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。実行対象と到達経路が不足し、クラッシュとコード実行の分岐もある。
- 確認ポイント: 実行対象、入力経路、実際の影響を確認する。

## CAPEC-12 メッセージ識別子の選択

- 公式CAPEC: [CAPEC-12](https://capec.mitre.org/data/definitions/12.html)
- 攻撃内容: 共有チャネルのメッセージ識別子を選び、他クライアントの情報取得や特権識別子の偽装につなげる攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-216 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: なりすまし・社会工学の媒介不足。通信・認証の文脈が不足し、盗聴・認証情報悪用・改変を選べない。
- 確認ポイント: 媒体、認証の有無、主な行為を確認する。

## CAPEC-28 ファジング

- 公式CAPEC: [CAPEC-28](https://capec.mitre.org/data/definitions/28.html)
- 攻撃内容: 多様な入力を対象へ送り、失敗や応答から弱点を見つけ、悪用用入力を作る攻撃。
- 到達 / 親 / Execution Flow: あり / なし / あり
- 草案判定: 有力候補
- 候補ATT&CK: [T1595](https://attack.mitre.org/techniques/T1595/)
- 未接続理由: 探索・脆弱性スキャン。既存草案の候補と整合する。
- 確認ポイント: 主目的が脆弱性探索か確認する。

## CAPEC-66 SQLインジェクション

- 公式CAPEC: [CAPEC-66](https://capec.mitre.org/data/definitions/66.html)
- 攻撃内容: ユーザー入力でSQL文を変形させ、データの参照・変更・削除などを行う攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-248 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。公開面・影響・実行基盤が不足している。
- 確認ポイント: DB境界、公開範囲、最終影響を確認する。

## CAPEC-74 状態の操作

- 公式CAPEC: [CAPEC-74](https://capec.mitre.org/data/definitions/74.html)
- 攻撃内容: アプリやハードウェアの状態を改変し、権限昇格・不正取引・DoSなどを誘発する攻撃。
- 到達 / 親 / Execution Flow: なし / なし / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。状態の実装と具体的な影響が不足している。
- 確認ポイント: 状態の保存場所、対象platform、影響を確認する。

## CAPEC-103 クリックジャッキング

- 公式CAPEC: [CAPEC-103](https://capec.mitre.org/data/definitions/103.html)
- 攻撃内容: 画面を重ねて、ログイン中の利用者に意図しないボタン操作をさせる攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-173 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。誘導先の行為が不足し、既存mappingだけでは目的を決められない。
- 確認ポイント: 認証・設定変更・データ操作のどれを誘導するか確認する。

## CAPEC-110 SOAPパラメータ改ざんによるSQLインジェクション

- 公式CAPEC: [CAPEC-110](https://capec.mitre.org/data/definitions/110.html)
- 攻撃内容: SOAPパラメータを改ざんし、サービス側の検証不備を通じてSQL文を操作する攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-66 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。公開面と影響が不足し、SOAP搬送だけでは対応先を決められない。
- 確認ポイント: SOAP endpointの公開範囲とDBへの影響を確認する。

## CAPEC-116 掘り下げ調査

- 公式CAPEC: [CAPEC-116](https://capec.mitre.org/data/definitions/116.html)
- 攻撃内容: 対象へ能動的にprobeを送り、悪用に使える情報を引き出す探索行為。
- 到達 / 親 / Execution Flow: あり / なし / なし
- 草案判定: 有力候補
- 候補ATT&CK: [T1595](https://attack.mitre.org/techniques/T1595/)
- 未接続理由: 探索・脆弱性スキャン。既存草案の候補と整合する。
- 確認ポイント: 単なる情報収集ではなく能動的な弱点探索か確認する。

## CAPEC-121 非本番インターフェースの悪用

- 公式CAPEC: [CAPEC-121](https://capec.mitre.org/data/definitions/121.html)
- 攻撃内容: 本番に残ったsample・test・debug用interfaceを探し、通常使えない情報や機能を利用する攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-113 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。公開面と利用結果が不足している。
- 確認ポイント: 外部公開か内部用か、取得情報や機能を確認する。

## CAPEC-123 バッファ操作

- 公式CAPEC: [CAPEC-123](https://capec.mitre.org/data/definitions/123.html)
- 攻撃内容: バッファの境界を越えて読み書きし、本来アクセスできないデータを扱う上位概念。
- 到達 / 親 / Execution Flow: なし / なし / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。一般化された上位概念で、具体的操作と影響がない。
- 確認ポイント: 読み書きの内容、platform、最終影響を確認する。

## CAPEC-178 クロスサイトFlash

- 公式CAPEC: [CAPEC-178](https://capec.mitre.org/data/definitions/178.html)
- 攻撃内容: 細工したリンクでFlashの外部参照を操作し、変数窃取やブラウザ内スクリプト実行を狙う攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-182 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。旧式クライアントと最終影響が不足している。
- 確認ポイント: Flashの存在と主目的が窃取かスクリプト実行か確認する。

## CAPEC-183 IMAP/SMTPコマンドインジェクション

- 公式CAPEC: [CAPEC-183](https://capec.mitre.org/data/definitions/183.html)
- 攻撃内容: Webメールへの入力にIMAP/SMTPコマンドを埋め込み、メールサーバーで実行させる攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-248 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。公開面とコマンド実行境界が不足している。
- 確認ポイント: Web侵入・メール操作・サーバー実行の境界を確認する。

## CAPEC-190 隠れた機能を明らかにする実行ファイルの解析

- 公式CAPEC: [CAPEC-190](https://capec.mitre.org/data/definitions/190.html)
- 攻撃内容: 実行ファイルを解析し、構造や隠れた機能を理解するリバースエンジニアリング。
- 到達 / 親 / Execution Flow: なし / CAPEC-167 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 分析・準備行為。侵入や攻撃実行が記載されていない。
- 確認ポイント: 解析後に別の侵入・実行・情報取得があるか確認する。

## CAPEC-194 データの出所の偽装

- 公式CAPEC: [CAPEC-194](https://capec.mitre.org/data/definitions/194.html)
- 攻撃内容: 認証不備を利用して別人のidentityからデータやサービスを提供し、追跡回避や権限利用を狙う攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-151 / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: なりすまし・社会工学の媒介不足。なりすましの媒体と目的が不足している。
- 確認ポイント: メール等の媒体、認証回避か表示偽装か、目的を確認する。

## CAPEC-261 隣接するユーザー・機密データ取得のためのファジング

- 公式CAPEC: [CAPEC-261](https://capec.mitre.org/data/definitions/261.html)
- 攻撃内容: 許可されたqueryを変形し、応答やerror logから本来の範囲外の機密情報を得る攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-54 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 探索・脆弱性スキャン。探索と情報漏えいの主目的を分けられない。
- 確認ポイント: 漏えい対象とquery形状、主目的を確認する。

## CAPEC-395 電子錠・アクセス制御の回避

- 公式CAPEC: [CAPEC-395](https://capec.mitre.org/data/definitions/395.html)
- 攻撃内容: カード・RFID・生体認証などの電子錠や施設アクセス制御を回避する物理攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-390 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 物理・旧式通信領域のスコープ差。ソフトウェア行為へ安全に接続できない。
- 確認ポイント: 施設への物理侵入が対象か確認する。

## CAPEC-400 RFIDチップの無効化または破壊

- 公式CAPEC: [CAPEC-400](https://capec.mitre.org/data/definitions/400.html)
- 攻撃内容: 受動RFID tagを無効化・破壊し、カードや物品を無応答にする物理攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-395 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 物理・旧式通信領域のスコープ差。既存mappingから候補を導けない。
- 確認ポイント: 物理作用と業務上の影響を確認する。

## CAPEC-410 情報聞き出し

- 公式CAPEC: [CAPEC-410](https://capec.mitre.org/data/definitions/410.html)
- 攻撃内容: 社会工学を使って個人から情報を聞き出す攻撃。
- 到達 / 親 / Execution Flow: なし / なし / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: なりすまし・社会工学の媒介不足。社会工学の媒体と誘導手段が不足している。
- 確認ポイント: 電子メール・音声・対面などの媒体と次の行為を確認する。

## CAPEC-420 希少性の認識への働きかけ

- 公式CAPEC: [CAPEC-420](https://capec.mitre.org/data/definitions/420.html)
- 攻撃内容: 供給が限られていると感じさせ、緊急性を利用して行動や情報開示を促す攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-417 / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: なりすまし・社会工学の媒介不足。媒介、対象行動、開示情報が不足している。
- 確認ポイント: 媒体と対象にさせる具体的行動を確認する。

## CAPEC-424 合意・ソーシャルプルーフの認識への働きかけ

- 公式CAPEC: [CAPEC-424](https://capec.mitre.org/data/definitions/424.html)
- 攻撃内容: 他者も同じ行動をしていると思わせ、対象を有利な行動へ誘導する攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-417 / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: なりすまし・社会工学の媒介不足。媒介、なりすまし、最終行動が不足している。
- 確認ポイント: 媒体、他者の偽装方法、最終行動を確認する。

## CAPEC-500 WebViewインジェクション

- 公式CAPEC: [CAPEC-500](https://capec.mitre.org/data/definitions/500.html)
- 攻撃内容: 悪性アプリのWebViewへコードを注入し、DOM・cookie操作や認証済み操作を行う攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-253 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。実装・目的・platformが不足している。
- 確認ポイント: cookie窃取・入力取得・Web操作のどれが主行為か確認する。

## CAPEC-540 バッファの過読

- 公式CAPEC: [CAPEC-540](https://capec.mitre.org/data/definitions/540.html)
- 攻撃内容: 入力でバッファ境界外を読み、情報漏えい・クラッシュ・コード実行を起こし得る攻撃。
- 到達 / 親 / Execution Flow: あり / CAPEC-123 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。影響と実行経路が不足している。
- 確認ポイント: 対象言語、公開面、実際の影響を確認する。

## CAPEC-554 機能バイパス

- 公式CAPEC: [CAPEC-554](https://capec.mitre.org/data/definitions/554.html)
- 攻撃内容: システムを守る機能の一部または全部を回避・無効化する一般的な攻撃概念。
- 到達 / 親 / Execution Flow: なし / なし / なし
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。保護機能の具体性が不足している。
- 確認ポイント: 回避する機能、手段、到達後の影響を確認する。

## CAPEC-598 DNSスプーフィング

- 公式CAPEC: [CAPEC-598](https://capec.mitre.org/data/definitions/598.html)
- 攻撃内容: 正規resolverより先に悪性DNS応答を返し、対象の名前解決を欺く攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-194 / なし
- 草案判定: 有力候補
- 候補ATT&CK: [T1557](https://attack.mitre.org/techniques/T1557/)
- 未接続理由: ネットワーク観測・位置付けの具体性。既存草案の候補と整合する。
- 確認ポイント: On/In-Path制御とDNS応答改変の有無を確認する。

## CAPEC-605 セルラー妨害

- 公式CAPEC: [CAPEC-605](https://capec.mitre.org/data/definitions/605.html)
- 攻撃内容: 基地局と携帯端末の通信を電波やノイズで妨害するセルラー通信攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-601 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 物理・旧式通信領域のスコープ差。既存mappingから候補を示せない。
- 確認ポイント: 無線インフラへの物理的妨害か確認する。

## CAPEC-610 セルラーデータ注入

- 公式CAPEC: [CAPEC-610](https://capec.mitre.org/data/definitions/610.html)
- 攻撃内容: モバイル通信や信号データへ注入し、通信妨害や監視を行う攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-240 / なし
- 草案判定: 妥当候補なし
- 候補ATT&CK: なし
- 未接続理由: 物理・旧式通信領域のスコープ差。方式・platform・影響が不足している。
- 確認ポイント: 注入位置と、妨害・監視のどちらが目的か確認する。

## CAPEC-621 パケットのタイミングとサイズの分析

- 公式CAPEC: [CAPEC-621](https://capec.mitre.org/data/definitions/621.html)
- 攻撃内容: 暗号化通信を傍受・記録し、パケットのタイミングやサイズから情報を推測する攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-189 / なし
- 草案判定: 有力候補
- 候補ATT&CK: [T1040](https://attack.mitre.org/techniques/T1040/)
- 未接続理由: ネットワーク観測・位置付けの具体性。既存草案の候補と整合する。
- 確認ポイント: 傍受経路、記録metadata、分析目的を確認する。

## CAPEC-676 NoSQLインジェクション

- 公式CAPEC: [CAPEC-676](https://capec.mitre.org/data/definitions/676.html)
- 攻撃内容: ユーザー入力やoperatorをNoSQL文へ混入し、認証回避・権限昇格・コード実行などを狙う攻撃。
- 到達 / 親 / Execution Flow: なし / CAPEC-248 / あり
- 草案判定: 判断保留
- 候補ATT&CK: なし
- 未接続理由: 入力脆弱性の実装・到達条件不足。公開面・実行基盤・影響が不足している。
- 確認ポイント: NoSQL実装、公開範囲、実際の影響を確認する。

## 集計と次の判断

- 判定: 有力候補4件、判断保留20件、妥当候補なし6件。
- 理由カテゴリ: 入力脆弱性の実装・到達条件不足14件、探索・脆弱性スキャン3件、なりすまし・社会工学の媒介不足5件、物理・旧式通信領域のスコープ差5件、ネットワーク観測・位置付けの具体性2件、分析・準備行為1件。
- 次に検証する方式: ATT&CK本文の語彙検索に、CAPEC親・兄弟の既存mappingを候補の優先情報として加え、確信がない場合は候補を出さず人間承認へ回す方式。
- 注意: この30件はCodexによるレビュー草案です。4件の候補も確定mappingではなく、人間の承認後に評価用ラベルとして扱います。
