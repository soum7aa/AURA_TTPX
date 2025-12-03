# 💬 Chatbot Query Examples - Threat Assistant

## 🎯 What Questions Can You Ask?

The Threat Assistant chatbot can answer questions about security threats, provide threat analysis, and guide you through using the system. Here are examples of queries you can ask:

---

## 🔍 Threat Detection Queries

### Malware Detection
- ✅ "I found malware on my system"
- ✅ "I detected a virus"
- ✅ "There's a trojan on my computer"
- ✅ "I found ransomware"
- ✅ "Suspicious malware detected"
- ✅ "Found a malicious file"
- ✅ "Critical malware threat"
- ✅ "Possible virus infection"

**Response:** Will classify as **Malware**, provide severity (Critical/High/Medium), and give 5 mitigation steps.

### Suspicious Behavior
- ✅ "Unusual process running"
- ✅ "Suspicious activity detected"
- ✅ "Weird process behavior"
- ✅ "Anomaly detected in processes"
- ✅ "Suspicious executable running"
- ✅ "Unknown script execution"
- ✅ "High CPU process detected"
- ✅ "Strange PowerShell command"

**Response:** Will classify as **Suspicious Behavior**, assess severity, and provide investigation steps.

### Network Threats
- ✅ "Suspicious network connection"
- ✅ "Unauthorized network access"
- ✅ "Network breach detected"
- ✅ "Suspicious IP connection"
- ✅ "Malicious domain connection"
- ✅ "Network intrusion detected"
- ✅ "Suspicious firewall activity"
- ✅ "Unusual network traffic"

**Response:** Will classify as **Network Threat**, provide severity, and give network security steps.

### File Security
- ✅ "I found an infected file"
- ✅ "Suspicious file download"
- ✅ "Malicious file detected"
- ✅ "File security concern"
- ✅ "Quarantine suspicious file"
- ✅ "File analysis needed"

**Response:** Will classify as **File Security** threat and provide file scanning/quarantine steps.

### EICAR Test File
- ✅ "I found an EICAR test file"
- ✅ "Found test virus file"
- ✅ "EICAR signature detected"
- ✅ "Test file detected"

**Response:** Will classify as **Test File (EICAR)**, explain it's safe, and provide test file information.

---

## 🆘 Help & Guidance Queries

### How-To Questions
- ✅ "How do I scan a file?"
- ✅ "How to check URL safety?"
- ✅ "How do I use this tool?"
- ✅ "What can this system do?"
- ✅ "Help me analyze a threat"
- ✅ "How to detect malware?"
- ✅ "How to quarantine files?"
- ✅ "How to check network connections?"

**Response:** Will provide step-by-step guidance on using the system features.

### General Security Questions
- ✅ "What should I do about security threats?"
- ✅ "How to protect my system?"
- ✅ "Best security practices"
- ✅ "What are security threats?"
- ✅ "Explain threat detection"

**Response:** Will provide general security recommendations and best practices.

### System Features
- ✅ "What features are available?"
- ✅ "What can I scan?"
- ✅ "How does threat detection work?"
- ✅ "What is YARA scanning?"
- ✅ "What is anomaly detection?"

**Response:** Will explain system capabilities and features.

---

## 🔎 Analysis & Investigation Queries

### Threat Analysis
- ✅ "Analyze this threat"
- ✅ "Check for threats"
- ✅ "Scan for malware"
- ✅ "Investigate suspicious activity"
- ✅ "What threats are present?"
- ✅ "Review security incidents"

**Response:** Will guide you to use scanning tools and review incidents.

### Incident Response
- ✅ "What incidents are stored?"
- ✅ "Review stored threats"
- ✅ "Check recent incidents"
- ✅ "What threats were found?"

**Response:** Will reference stored incidents and guide you to review them.

---

## 📝 Example Conversations

### Example 1: Malware Detection
**You:** "I found malware on my system"

**Chatbot Response:**
- Classification: Malware
- Severity: High
- Message: "Malware threat identified. Action required."
- Mitigation Steps:
  1. Run system scan
  2. Quarantine suspicious files
  3. Check for unusual processes
  4. Review system logs
  5. Update security tools

### Example 2: Network Threat
**You:** "Suspicious network connection detected"

**Chatbot Response:**
- Classification: Network Threat
- Severity: High
- Message: "Suspicious network activity detected."
- Mitigation Steps:
  1. Check network monitor for details
  2. Verify remote hostnames
  3. Block suspicious connections
  4. Review firewall rules
  5. Monitor traffic patterns

### Example 3: Help Request
**You:** "How do I scan a file?"

**Chatbot Response:**
- Classification: Benign
- Severity: Low
- Message: "General security query. Here's how to proceed."
- Mitigation Steps:
  1. Use the File Scanner page to upload files
  2. Wait for scan results
  3. Review YARA matches and heuristics
  4. Quarantine if threats found
  5. Check incident logs

### Example 4: EICAR Test
**You:** "Found EICAR test file"

**Chatbot Response:**
- Classification: Test File (EICAR)
- Severity: Low
- Message: "EICAR test file detected. This is safe - used for testing security tools."
- Mitigation Steps:
  1. No action needed - this is a test file
  2. It is designed to be detected by antivirus software
  3. Safe to delete if not needed
  4. Verify detection is working correctly

---

## 🎯 Query Types Supported

### 1. Threat Reporting
Ask about threats you've discovered:
- "I found [threat type]"
- "[Threat type] detected"
- "Suspicious [component]"

### 2. Help Requests
Ask for guidance:
- "How do I [action]?"
- "What is [feature]?"
- "Help with [task]"

### 3. Analysis Requests
Ask for threat analysis:
- "Analyze [threat]"
- "Check [component]"
- "Review [item]"

### 4. General Queries
Ask general security questions:
- "What should I do?"
- "Best practices"
- "Security recommendations"

---

## 💡 Tips for Better Responses

### Be Specific
- ✅ Good: "I found malware on my system"
- ❌ Less clear: "problem"

### Use Threat Keywords
- ✅ Use words like: malware, virus, suspicious, network, process, file
- ✅ Mention severity: critical, urgent, high-risk
- ✅ Describe the issue: infected, malicious, unauthorized

### Ask Action-Oriented Questions
- ✅ "How do I scan a file?"
- ✅ "What should I do about this threat?"
- ✅ "How to check network connections?"

---

## 🔍 Response Format

Every response includes:
1. **Classification**: One of 5 categories (Malware, Suspicious Behavior, Network Threat, Benign, Test File)
2. **Severity**: Low, Medium, High, or Critical (with color-coded badge)
3. **Message**: Brief summary of the threat/query
4. **Mitigation Steps**: 3-5 numbered actionable steps

---

## 🎨 Visual Response Example

When you type: **"I found malware"**

You'll see:
```
┌─────────────────────────────────────┐
│ Malware threat identified. Action   │
│ required.                           │
│                                     │
│ Classification: Malware             │
│ Severity: HIGH [red badge]          │
│                                     │
│ Mitigation:                         │
│ 1. Run system scan                  │
│ 2. Quarantine suspicious files      │
│ 3. Check for unusual processes      │
│ 4. Review system logs               │
│ 5. Update security tools            │
└─────────────────────────────────────┘
```

---

## 🚀 Quick Test Queries

Try these to test the chatbot:

1. **"I found malware"** → Should show High severity, Malware classification
2. **"Suspicious network connection"** → Should show High severity, Network Threat
3. **"Found EICAR test file"** → Should show Low severity, Test File classification
4. **"How do I scan a file?"** → Should show guidance steps
5. **"Help"** → Should provide general assistance

---

**Try any of these queries in the Threat Assistant panel on the dashboard!** 💬


