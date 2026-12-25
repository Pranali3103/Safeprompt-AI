# Topic A: PII Engine (Microsoft Presidio & spaCy)

**Goal:** Learn how Presidio extracts exact character offsets (`start_index`, `end_index`) so you can map secrets statefully.

**What to study:** How Presidio returns `RecognizerResult` objects containing `entity_type`, `start`, `end`, and `score`.

## Exact Search Queries

- "Microsoft Presidio AnalyzerEngine python entity offsets"
- "Presidio custom recognizers pattern matching"
- "spaCy en_core_web_lg NER benchmark latency"

## 1. Microsoft Presidio AnalyzerEngine python entity offsets

**Link:** https://presidio.dataprivacystack.org/learn_presidio/

### Microsoft Presidio

Microsoft Presidio is an open-source data protection and de-identification framework. It helps find and hide private data—like names, phone numbers, and credit card numbers—in text, images, and tables. Teams use it to scrub personal data before sending information to AI tools, logs, or external databases.

**Core Modules**

- **Analyzer:** Finds private data using pattern matching, context clues, and smart language models.
- **Anonymizer:** Hides the found data by replacing, masking, redacting, or encrypting it.
- **Image Redactor:** Scans images or documents to blur out or hide sensitive text.

**How it works**

- Combines simple word patterns (regex) with machine learning (Named Entity Recognition) to spot private facts.
- Checks extra clues in the sentence to make sure the match is correct.
- Runs locally on your own computer or server so your private data stays safe.

### en_core_web_lg

`en_core_web_lg` is a large English language pipeline for the spaCy Natural Language Processing library. It is trained on web text like blogs, news, and comments, and provides vocabulary, syntax, named entities, and 300-dimensional word vectors.

**Model Specifications**

- **Language:** English (en)
- **Type:** Core vocabulary, syntax, entities, and word vectors (core_web)
- **Size:** Large (lg), roughly 380 MB to 788 MB depending on the release version
- **Word Vectors:** Over 500k unique 300-dimensional vectors

### spaCy

spaCy is a free, open-source Python library designed for advanced Natural Language Processing (NLP). Built for production use, it is optimized for high performance, speed, and efficiency when analyzing large volumes of text.

**Core Features**

- **Tokenization:** Splits raw text into words, punctuation, and symbols.
- **Named Entity Recognition (NER):** Finds and labels entities like people, companies, and dates.
- **Part-of-Speech (POS) Tagging:** Marks words as nouns, verbs, adjectives, etc.
- **Dependency Parsing:** Analyzes the grammatical structure and relationships between words.
- **Lemmatization:** Assigns the base or dictionary form of words.
- **Text Classification:** Assigns labels or categories to entire documents.

**Key Advantages**

- **Fast and Efficient:** Core components are written in Cython for high speed.
- **Production-Ready:** Built for real-world software rather than just research experiments.
- **Pre-trained Pipelines:** Supports robust models for over 70 languages.
