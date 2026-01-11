# ET-BERT 加密流量分類系統

## 專案說明

本專案以 **ET-BERT（Encrypted Traffic BERT）** 論文為設計基礎，示範一套 **加密流量分析（Encrypted Traffic Analysis）** 的完整流程。系統在不解析封包內容（payload）的前提下，僅利用 **流量行為與統計特徵**，對下列流量進行分類：

* 合法遠端控制流量：TeamViewer、AnyDesk
* 惡意控制通訊：Ransomware C2、Cobalt Strike Beacon
* 一般加密流量：Normal HTTPS

本作業重點在於 **方法設計、特徵建模與實驗流程展示**，而非追求實際部署等級的模型效能。

---

## 支援的流量類別

| 類別            | 風險等級        | 說明                    |
| ------------- | ----------- | --------------------- |
| TeamViewer    | 🟡 MEDIUM   | 合法遠端桌面軟體，可能被濫用        |
| AnyDesk       | 🟡 MEDIUM   | 合法遠端桌面軟體，可能被濫用        |
| Ransomware_C2 | 🔴 CRITICAL | 勒索軟體命令與控制通訊           |
| CobaltStrike  | 🔴 CRITICAL | 滲透測試 / 攻擊框架 Beacon 行為 |
| Normal_HTTPS  | 🟢 LOW      | 一般正常 HTTPS 加密流量       |

---

## 系統方法概述（ET-BERT Concept）

ET-BERT 將加密流量視為「序列資料」，類似自然語言處理中的 token sequence。

在本專案中，每一條 flow 會被建模為一組封包序列，並萃取下列特徵：

* 封包數量（Packet Count）
* 平均封包大小（Average Packet Size）
* 流量持續時間（Flow Duration）
* 封包到達間隔（Inter-arrival Time）
* 傳輸速率（Packets / Bytes per Second）
* Payload Entropy（加密隨機度）

這些特徵對應 ET-BERT 中「token embedding + 時序關係建模」的設計理念。

---

## Pre-training 與 Fine-tuning 說明

在原始 ET-BERT 論文中：

* **Pre-training**：使用大量未標記的加密流量，透過 Masked Language Modeling 學習通用流量表示
* **Fine-tuning**：針對特定任務（如惡意流量分類）進行監督式訓練

本作業中，由於時間與資源限制，採用 **ET-BERT-style heuristic classifier** 來模擬 fine-tuned 模型在不同流量型態下的決策行為，重點在於：

* 類別設計合理性
* 特徵與攻擊行為的對應關係
* 可解釋的分類結果

---

## Demo 與使用方式

本專案內建模擬流量產生器，可直接展示各類流量的分類結果。

### 執行方式

```bash
python traffic_classifier.py
```

### Demo 內容

* TeamViewer 流量模擬
* AnyDesk 流量模擬
* Cobalt Strike Beacon 行為
* Ransomware C2 通訊
* Normal HTTPS 流量

執行後會輸出各流量的預測類別與信心度（confidence）。

---

## LLM 與 ET-BERT 方法比較

相較於通用大型語言模型（LLM），ET-BERT 類方法在加密流量分析上具備以下優勢：

* 不需解析 payload，適用於 TLS/HTTPS 等加密通訊
* 模型結構與流量時序特性高度對齊
* 計算成本與部署門檻較低
* 適合資安場域中的即時分析需求

因此，ET-BERT 更適合作為 **網路流量行為分析的專用模型**。

---

## 專案結構說明

```text
et-bert-traffic-analysis-main/
├── traffic_classifier.py   # 主程式（Demo 與分類核心）
├── README.md               # 專案說明文件
├── .gitignore              # 忽略 PCAP、環境與暫存檔案
```
---

## 作者

Yangcheng
