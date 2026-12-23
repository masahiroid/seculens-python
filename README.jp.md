# SecuLens for Python

[English](README.md) | [日本語](README.jp.md)

SPDX・CycloneDX（JSON形式）のSBOMから、顧客への報告やチーム内レビューに使える日本語または英語のWordレポートを作成する、SecuLensの独立したPython実装です。依存関係をOSVの脆弱性情報と照合し、SPDXライセンス式のポリシー確認、PythonのAST解析を行い、判定根拠を含む結果をJSONでも出力します。Python 3.11以降が必要です。Node.jsやTrivyの実行環境は不要です。

[![サンプルSBOMから生成した日本語Wordレポートの1ページ目](https://raw.githubusercontent.com/masahiroid/seculens/main/samples/preview-ja.png)](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)

**インストール前に確認できるサンプル：** 入力SBOMはこのリポジトリの[`examples/cyclonedx.json`](https://github.com/masahiroid/seculens-python/blob/main/examples/cyclonedx.json)です。同じSBOMと説明用の合成脆弱性データから、架空の顧客名でnpm版が生成した[Wordレポート](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.docx)と[JSON](https://github.com/masahiroid/seculens/blob/main/samples/report-ja.json)を確認できます。脆弱性とライセンスの検出結果は3つの実装で一致します。

詳しい使い方：[Zennの実演記事](https://zenn.dev/masahiroid/articles/seculens-evidence-and-rescan)・[TIPの製品ページ](https://tip.co.jp/seculens/)・[npm版](https://github.com/masahiroid/seculens/blob/main/README.jp.md)。エディター上でSBOMを確認するなら[SBOM Vulnerability Scanner](https://marketplace.visualstudio.com/items?itemName=masahirocom.sbom-vulnerability-scanner)、CIや定期実行でレポートを作るならSecuLensが向いています。

完全なSASTや法令遵守の判定ではありません。脆弱性の一致は指定したデータベースに基づく根拠、ASTの検出は確認候補です。

## 最短手順：サンプルSBOMから日本語Wordレポートを作る

サンプルファイルはPyPIのパッケージに含まれないため、GitHubから取得します（ネットワーク接続が必要なのは取得時だけです）。

```sh
mkdir seculens-demo && cd seculens-demo
python3 -m venv .venv && . .venv/bin/activate
python -m pip install seculens
for f in cyclonedx.json database.json policy.json; do
  curl -fsSLO "https://raw.githubusercontent.com/masahiroid/seculens-python/main/examples/$f"
done
seculens scan cyclonedx.json --db database.json --policy policy.json \
  --customer "Sample Customer Inc." --target "Demo Storefront" \
  --lang ja --report-style customer --output reports/sample
```

`reports/sample/report.docx`（日本語Wordレポート）と`reports/sample/report.json`が作成され、入力の`sbom.json`と`database.json`の写しも保存されます。検査自体は取得した合成データを`--db`で指定するため、ネットワークに接続しません。自分のSBOMを検査するときは`--db …`の代わりに`--fetch-osv`を指定します。この場合はネットワーク接続が必要で、パッケージ名とエコシステムを`api.osv.dev`へ送信します。

## インストール

[PyPI](https://pypi.org/project/seculens/)からインストールできます。

```sh
python -m pip install seculens
seculens
```

Wheelは[GitHub Releases](https://github.com/masahiroid/seculens-python/releases)からも取得できます。開発用の導入：

```sh
python -m venv .venv
# 仮想環境を有効にしてから実行
pip install -e '.[dev]'
seculens --version
```

## 対話ウィザード

引数なしで起動すると設定ウィザードが始まります。既定の言語は英語です。言語選択でEnterを押すと英語、`ja`を入力すると日本語になり、選択した言語をWordレポートにも使います。

```sh
seculens
# 日本語で直接開始
seculens wizard --lang ja
```

既存SBOMの検査またはSBOM生成を選び、パスとオプションを入力します。検査ではローカルOSVデータベースまたはOSVからの取得、任意のライセンスポリシーとソースフォルダー、顧客名・対象名・作成者、レポート形式、出力先、検出時の終了方針を設定します。ウィザードでは顧客提出用レポートが既定です。

最後に設定を確認して開始します。入力終了（EOF）や最後の確認で`n`を選ぶと中止し、Ctrl+Cでも中断できます。OSVへ送信する情報は実行前に表示します。相対パスは現在の作業フォルダーを基準に指定してください。従来の`scan`／`sbom`コマンドも使えます。

## リポジトリのサンプルをオフラインで実行する

リポジトリ内のサンプルを使う例：

```sh
seculens scan examples/cyclonedx.json --db examples/database.json \
  --policy examples/policy.json --source examples \
  --customer "サンプル顧客" --lang ja --output reports/sample
```

`examples/database.json`は実演用の架空データで、本番の脆弱性データベースではありません。`report.docx`、`report.json`、`sbom.json`、`database.json`を出力します。日本語WordレポートにはSIL Open Font LicenseのNoto Sans JPを埋め込みます。

OSVから候補を取得する場合は明示的に指定します。

```sh
seculens scan bom.json --fetch-osv --policy examples/policy.json --output reports/live
```

`api.osv.dev`へ送信するのはパッケージ名とエコシステムだけで、照合はローカルで行います。オフライン検査には`--db`を使います。ページ分割、撤回済み情報、バージョン範囲、脆弱性の別名、未対応のパッケージ識別情報、不完全な範囲を扱います。`no-match`は脆弱性がないことを保証しません。根拠ハッシュで検査に使ったSBOM・データベースのテキストを特定できます。

## ロックファイル整合性とクールオフ

検査のたびに、`--source`のディレクトリ（指定がなければSBOMと同じディレクトリ）にある`package-lock.json`と`composer.lock`を読み込み、次を報告します。

- `SC-INSECURE-REGISTRY-URL`: `http://`で取得・ダウンロードされるパッケージ。
- `SC-INTEGRITY-MISMATCH`: `package-lock.json`の`integrity`値が、同じ名前・バージョン・アルゴリズムのSBOMハッシュのどれとも一致しない。SBOMの16進ハッシュは、npmと同じbase64に変換して比較します。

ロックファイルがない、または読み込めない場合は対象外です。このチェックはネットワークを使いません。

```sh
seculens scan sbom.json --db database.json --cool-off 7 --output reports
```

`--cool-off 日数`（1〜3650）を指定すると、公開から指定日数未満のnpm・PyPI・Packagistのリリースを`SC-PACKAGE-AGE-UNVERIFIED`として報告します。パッケージ名とバージョンを`registry.npmjs.org`、`pypi.org`、`repo.packagist.org`に送信します。公開日を取得できなかったリリースは指摘になりませんが、その場合はレポートの制約事項（Word報告書を含む）に、一部のコンポーネントでクールオフ期間を確認できなかった旨を記載します。MCPの`seculens_scan`ツールでも`lockfileDir`と`coolOffDays`として指定でき、結果にはレポートの`limitations`が含まれます。

## SBOMの生成

[Syft](https://github.com/anchore/syft)を別途導入して実行します。

```sh
seculens sbom ./project --format cyclonedx --output bom.cdx.json
seculens sbom ./project --format spdx --output bom.spdx.json
```

`--syft /path/to/syft`で実行ファイルを指定できます。SecuLensは生成された出力を検証します。既存のCycloneDX 1.4〜1.7 JSON、SPDX 2.2／2.3 JSONも直接読み込めます。実装言語にかかわらず、Package URLでnpm、PyPI、Packagistの依存関係を識別します。SPDX 3とXMLは未対応です。

## ライセンスポリシー

```json
{"allow": ["MIT", "Apache-2.0", "BSD-3-Clause"], "deny": ["GPL-3.0-only"]}
```

SPDXの`AND`は全分岐の許可、`OR`はいずれかの選択肢の許可が必要です。`WITH`例外は完全に一致するポリシー項目が必要です。不明・未記載の式は要確認です。設定したポリシーの評価であり、すべての法的義務や規制への適合を判定するものではありません。

## 優先度付け

ポリシーファイルに任意の `context` を追加すると、環境に合わせて脆弱性を順位付けできます。指定しない場合、レポートに優先度は付きません。重大度とCVSSスコアは変わりません。

```json
{
  "allow": ["MIT"],
  "context": {
    "defaults": { "exposure": "internal", "justification": "社内ネットワークでのみ稼働" },
    "components": [
      { "name": "lodash", "ecosystem": "npm", "reachability": "not-reachable", "justification": "ビルドスクリプトでのみ使用" }
    ]
  }
}
```

基準は、CriticalがP1、HighとUnratedがP2、MediumがP3、LowとNoneがP4です。指定した要素ごとにP1〜P4の範囲で1段階動きます。NoneはP4のままです。

| 要素 | 上げる | 変えない | 下げる |
|---|---|---|---|
| `exposure` | `internet` | `internal` | `isolated` |
| `reachability` | `reachable` | `unknown` | `not-reachable` |
| `criticality` | `high` | `medium` | `low` |

パッケージ名（指定があれば`ecosystem`も）が一致し、その要素を指定している最初の`components`の項目が使われ、なければ`defaults`が使われます。どの項目にも`justification`が必須です。各指摘の`priority`には、使った要素、効果、出典、根拠を記録し、Wordレポートにも表示します。SecuLensは申告内容を検証しないため、優先度は悪用可能性を確定するものではありません。

## 適用除外（waiver）

適用除外は、承認済みの判断として指摘への対応を期限まで見送ることを記録します。`--waivers`でファイルを指定します。

```json
{
  "schemaVersion": "1.0",
  "waivers": [
    {
      "ruleId": "GHSA-xxxx-xxxx-xxxx",
      "subject": "pkg:npm/example@1.2.3",
      "justification": "該当関数は本番ビルドで使用していない",
      "approvedBy": "セキュリティチーム",
      "expires": "2027-03-31"
    }
  ]
}
```

```sh
seculens scan sbom.json --db osv.json --waivers waivers.json --fail-on-findings
```

- `ruleId`は指摘のルールIDまたは関連ID（エイリアス）のいずれかに一致します。`subject`（任意）は指摘の対象と完全一致が必要で、省略するとすべての対象に適用します。
- `justification`、`approvedBy`、`expires`（`YYYY-MM-DD`、当日を含む。レポート作成日（UTC）と比較）は必須です。未知のキーや不正な日付は終了コード2で拒否します。
- 適用除外した指摘は状態と根拠をそのまま残し、`waiver`（出典、理由、承認者、期限）を記録します。除外されるのは終了コードの判定のみで、Wordレポートでは指摘の下に表示します。
- 期限切れの適用除外は適用されず、確認用の`WAIVER-EXPIRED`を追加します。どの指摘にも一致しない場合は`WAIVER-UNMATCHED`を追加します。
- `seculens validate waivers.json --kind waivers`で`schemas/waivers-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`waivers`として受け付けます。

## ベースライン差分

2つの`report.json`（例: 前月のレポートと今回のレポート）を比較します。

```sh
seculens diff baseline/report.json reports/report.json -o diff.json --fail-on-new
```

- 指摘はカテゴリ、ルールID、対象、ファイルの組で対応付けます。行番号、概要、根拠の違いは無視します。同じ組が複数ある場合はレポート内の順に対応付けます。
- 各項目は`new`（新規）、`resolved`（解消）、`changed`（変更）、`unchanged`（変更なし）のいずれかです。`changes`には`status`、`severity`（レベル）、`priority`（レベル）、`waiver`のうち異なるものが入ります。
- 今回の指摘に適用除外がなく、ベースラインの適用除外が今回のレポート日付（UTC）でまだ有効な場合は、`carriedWaiver`として引き継ぎます。期限切れの適用除外は引き継がず、項目は`changed`になります。
- `-o`を省略すると差分JSONを標準出力に出します。`--fail-on-new`は、適用除外のない新規指摘に影響のある脆弱性、拒否ライセンス、セキュリティ候補があれば終了コード`1`を返します。不正なレポートは終了コード`2`です。
- 出力は`schemas/diff-1.1.schema.json`に従います（`seculens validate diff.json --kind diff`）。MCPの`seculens_diff`は`baselinePath`と`currentPath`を受け付けます。

## 修正ガイダンス

使用したDBに修正版の記載がある場合、脆弱性の指摘に`remediation.upgradeTo`を付けます。これは、導入中のバージョンより新しい`fixed`のうち、統合したどのアドバイザリにも該当しない最小のバージョンです。推奨対応も「Upgrade to X or later, …」（Word日本語版では「X以降へ更新し…」）になります。根拠はDBスナップショットのみなので、更新後の動作を必ず検証してください。該当するバージョンがない指摘は従来の推奨対応のままです。

## レビュアーノート

`--notes`で指摘にレビュアーのコメントを付けます。

```json
{
  "schemaVersion": "1.0",
  "notes": [
    { "ruleId": "GHSA-xxxx-xxxx-xxxx", "subject": "pkg:npm/lodash@4.17.20", "author": "セキュリティチーム", "text": "3月のリリースで更新予定。" }
  ]
}
```

- `ruleId`は指摘のルールIDまたは関連IDに一致します。`subject`（任意）で対象を1つに限定できます。一致したノートはファイル順に指摘の`notes`（source、author、text）へ追加し、Word報告書では指摘の下に表示します。
- どの指摘にも一致しないノートは、確認用の`NOTE-UNMATCHED`を追加します。ノートはステータスや終了コードを変えず、SecuLensは内容を検証しません。
- `seculens validate notes.json --kind notes`で`schemas/notes-1.0.schema.json`に照らして検証できます。MCPの`seculens_scan`も同じ内容を`notes`として受け付けます。

## レポートテンプレート

テンプレートでWord報告書の文言と構成を再利用できます。

```json
{
  "schemaVersion": "1.0",
  "title": "四半期サプライヤーセキュリティ評価",
  "introduction": "本評価は12月1日に納品されたリリース候補を対象とします。",
  "closing": "ご質問は security@example.com までお寄せください。",
  "issuer": "Example Security",
  "style": "customer",
  "language": "ja",
  "includeComponents": false
}
```

```sh
seculens scan sbom.json --db osv.json --template template.json
```

- `schemaVersion`以外はすべて任意です。`title`は表題を置き換え、`introduction`は冒頭の要約の後、`closing`は報告書の末尾に入ります。`includeComponents: false`で構成部品の表を省略します。
- `style`、`language`、`issuer`は既定値です。コマンドラインの`--report-style`、`--lang`、`--issuer`が優先します。
- `seculens validate template.json --kind template`で`schemas/template-1.0.schema.json`に照らして検証できます。テンプレートはJSON報告書を変えません。

## Pythonソース解析

`--source`で`.py`ファイルを読み込み、インポート・実行せずに解析します。`eval`／`exec`、OSのシェル呼び出し、リテラルの`shell=True`を使う`subprocess`、pickleのデシリアライズ、安全なローダーが明示されていないYAML読み込みを確認候補として検出します。循環的複雑度が10を超える場合、ネスト深度が4を超える場合も確認対象です。

データフロールール（`PY-TAINT-*`）は、1つの関数内（またはモジュールのトップレベル）でユーザー入力をソースの記述順に追跡します。ソースは`request.args`・`.form`・`.values`・`.json`・`.data`・`.cookies`・`.headers`・`.files`・`.GET`・`.POST`・`.body`・`.query_params`（Flaskの`request`または`request`という名前の変数）、`sys.argv`、`input()`です。代入（タプルへの代入を含む）、`+=`、セイウチ演算子、`for`の変数、f文字列、書式化、関数呼び出しを通じて汚染が伝わり、再代入または`int`、`float`、`bool`、`shlex.quote`、`html.escape`、`markupsafe.escape`、`os.path.basename`、`urllib.parse.quote`／`quote_plus`、`werkzeug.utils.secure_filename`を通すと解除されます。シンクは`eval`／`exec`（`PY-TAINT-CODE`）、`os.system`・`os.popen`・`subprocess`の呼び出し（`PY-TAINT-COMMAND`）、`.execute`・`.executemany`・`.executescript`・`.raw`の第1引数（`PY-TAINT-SQL`）、`render_template_string`・`Markup`・`mark_safe`（`PY-TAINT-HTML`）、`open`・`os.remove`・`os.unlink`・`os.listdir`・`shutil.rmtree`・`flask.send_file`の第1引数（`PY-TAINT-PATH`）、`pickle.load(s)`・`marshal.loads`・`yaml.unsafe_load`の第1引数（`PY-TAINT-DESERIALIZATION`）です。根拠には`source request.args (line 5) -> sink os.system (line 7)`のようにソースとシンクの行を記録します。引数はソースとして扱わず、入れ子の関数とlambdaは別のスコープです。分岐は条件を考慮せず記述順に読みます。

インポートと別名は構文から識別しますが、同名のローカル変数、動的な別名、関数間のデータフロー、悪用可能性は解決しません。構文エラーは解析範囲の不足として記録します。仮想環境、依存関係・ビルドフォルダー、シンボリックリンクはスキップします。JS／TSソース解析には[TypeScript版](https://github.com/masahiroid/seculens)を使ってください。PHPソース解析には[独立したPHP版](https://github.com/masahiroid/seculens-php)を使ってください。

## スキーマ検証

```sh
seculens validate sbom.json                 # SPDX 2.2/2.3 または CycloneDX 1.4〜1.7 JSON
seculens validate report.json --kind report # SecuLens レポートスキーマ 1.1〜1.4
seculens validate waivers.json --kind waivers # SecuLens 適用除外ファイル 1.0
seculens validate diff.json --kind diff       # SecuLens レポート差分 1.0〜1.1
seculens validate notes.json --kind notes   # SecuLens レビュアーノート 1.0
seculens validate template.json --kind template # SecuLens レポートテンプレート 1.0
```

同梱の公式スキーマ（`schemas/`、出典・ハッシュ・ライセンスはそのREADME参照）でオフライン検証します。出力はJSON `{valid, schema, errors[]}` です。終了コード `0` は妥当、`2` は不正・未対応バージョン・入力エラーです。構造と書式の検証のみで、SBOMの網羅性や検出結果の正しさは保証しません。

## 終了コードとAPI

- `0`：検査完了。検出結果が存在する場合もあります。
- `1`：`--fail-on-findings`指定時に脆弱性、拒否ライセンス、セキュリティ確認候補を検出。
- `2`：解析範囲の不足または実行エラー。指定時は終了コード1が優先されます。
- 有効な適用除外がある指摘は、終了コード`1`・`2`の判定に含めません。

```python
from seculens import scan_sbom, write_word_report

report = scan_sbom(sbom_text, records, policy={"allow": ["MIT"]}, customer="顧客名")
write_word_report(report, "report.docx", language="ja")
```

JSONスキーマ1.1はTypeScript版と共通です。照合にはPyPIのPEP 440、npmのSemVer、Composerのバージョン（安定度の順序 dev／alpha／beta／RC／stable／patch を含む）に対応します。ComposerのブランチやGitコミット範囲は未評価になる場合があります。顧客固有のリスク優先順位付け、到達可能性、コンテナー／OSのスキャン、完全なSASTは今後の課題です。レポートでは未実施の検査を実施済みと扱いません。

## 検証・開発

```sh
pytest
ruff check .
ruff format --check .
pip-audit
python -m build
python -m twine check dist/*
```

[セキュリティポリシー](SECURITY.md)も参照してください。コードはApache-2.0、同梱の日本語フォントはSIL OFLです。第三者の資産は[NOTICE](NOTICE)に記載しています。

## 顧客提出用レポート

`--report-style customer`で、表紙、要約、重大度の色分け、優先順の検出一覧、番号付き詳細、コンポーネントの評価範囲表、根拠ハッシュ、ページ番号を含むWordレポートを生成します。標準形式は`--report-style standard`で指定できます。コマンド直接実行では標準形式が既定です。

```sh
seculens scan bom.json --db database.json --policy policy.json \
  --customer "顧客企業" --target "顧客Webサービス" \
  --issuer "セキュリティ評価チーム" --lang ja \
  --report-style customer --output reports/customer
```

`--target`は対象システム名で、未指定時はSBOMのファイル名です。`--issuer`は表紙の作成者・文書の著者です。両方とも省略できます。レポートIDにはSBOMハッシュ、DBハッシュ、評価日時を使います。検出番号で一覧と詳細を対応させ、コード・ライセンスの確認状態と脆弱性の重大度を分けて表示します。

重大度の色はCritical／Highが赤、Mediumが黄、Lowが青、Noneが緑、Unratedが灰色です。色に加えてラベルも表示します。脆弱性の件数はコンポーネントごとに別名を統合し、カテゴリ別件数には確認候補も含めます。CVSSの0点／Noneは重大度の区分であり、脆弱性がないことの証明ではありません。

重大度は検証済みCVSS 3.0／3.1基本ベクトル、CVSS 4.0ベクトル、または認識可能な`database_specific.severity`に基づきます。パッケージ固有のOSV `affected.severity`は、その影響エントリーの全体ベクトルより優先します。別名統合時には根拠を保存し、対応する重大度のうち最も高いものを表示します。情報源で評価が異なる場合もラベル・ベクトル・スコアをJSONに残します。CVSS 2や不正なベクトルは計算せず、他に使える情報がなければUnratedです。本文、AST確認候補、ライセンスから重大度を推測しません。

JSONスキーマ1.1には任意の`severity`（重大度、任意の基本スコア、情報源ID・フィールドパス・元の値）とCLIの`sourceAnalysis`実行情報を追加しています。表示用の並び替えで評価JSONは変更しません。Wordには重大度の根拠を簡潔に表示し、元のメタデータと参照先はJSONに保存します。このモードは表示形式と重大度の根拠を追加するもので、脆弱性の照合条件は変えません。

参照：[CVSS 3.1仕様](https://www.first.org/cvss/v3.1/specification-document)、[OSVスキーマ](https://ossf.github.io/osv-schema/)。

```python
write_word_report(report, "customer.docx", language="ja", style="customer", issuer="評価チーム")
```
