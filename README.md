# 基於 eBPF 與機器學習的網路流量監測與 SYN Flood 偵測系統

## 專題簡介

本專題旨在開發一套結合 **eBPF 與機器學習** 的網路流量監測系統，針對 TCP 流量進行即時統計與分析，並利用機器學習模型辨識潛在的 SYN Flood 攻擊。

系統透過 Linux TC Hook 掛載 eBPF 程式，在核心空間收集 TCP 封包資訊，並將統計結果儲存於 BPF Maps。接著由 Python 使用者空間程式定期讀取資料，計算時間窗口特徵，交由機器學習模型進行即時推論，最後依據多窗口判斷機制產生異常告警。

## 核心技術

- **eBPF / TC Hook**：在 Linux 核心空間解析與統計網路封包。
- **BPF Maps**：儲存逐流量統計資料，供使用者空間讀取。
- **Python**：負責資料收集、特徵處理、模型推論與告警。
- **Logistic Regression**：建立正常流量與 SYN Flood 攻擊的分類模型。
- **StandardScaler**：進行特徵標準化，確保即時推論與模型訓練使用一致的資料尺度。

## 系統主要功能

1. **即時網路流量監測**：依據 TCP 五元組統計封包數、位元組數及 SYN 相關資訊。
2. **時間窗口特徵分析**：透過相鄰統計快照的差分，取得約一秒的流量變化特徵。
3. **機器學習推論**：使用訓練完成的 Logistic Regression 模型，計算流量屬於攻擊的機率。
4. **多窗口告警機制**：結合攻擊機率、最低 SYN 封包數量及多窗口判斷，降低短暫流量波動造成的誤報。
5. **資料紀錄**：將流量統計與偵測結果輸出至 CSV，供後續分析與實驗評估。

## 系統架構

```text
Network Traffic
      │
      ▼
 Linux TC Hook
      │
      ▼
 eBPF Packet Analysis
      │
      ▼
     BPF Maps
      │
      ▼
 Python Collector
      │
      ▼
 Feature Extraction
      │
      ▼
 Logistic Regression
      │
      ▼
 Multi-window Detection
      │
      ▼
 Alert & CSV Logging
```

## 專題目標

本專題希望透過 eBPF 在核心空間進行網路資料收集，減少使用者空間直接處理原始封包的需求，並結合機器學習提升異常流量辨識能力，建立一套具備即時監測、異常分類及告警紀錄功能的 SYN Flood 偵測系統。

目前系統以流量監測與告警為主，尚未實作自動封包阻擋功能。
