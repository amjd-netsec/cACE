#include <iostream>
#include <string>
#include <vector>
using namespace std;

// ---------------- Range ----------------
class range {
public:
    long long minVal, maxVal;

    range(long long lo = 0, long long hi = 0) : minVal(lo), maxVal(hi) {}
    bool isAny() { return minVal == 0 && maxVal == 4294967295; }
    bool overlaps(range o) { return minVal <= o.maxVal && o.minVal <= maxVal; }
    bool contains(range o) { return minVal <= o.minVal && maxVal >= o.maxVal; }
    long long size() { return maxVal - minVal; }
};

range sharedRange(range a, range b) {
    long long lo = (a.minVal > b.minVal) ? a.minVal : b.minVal;
    long long hi = (a.maxVal < b.maxVal) ? a.maxVal : b.maxVal;
    return range(lo, hi);
}

// ---------------- IP & Port functions 
long long parseIP(string s) {
    long long p[4] = {0, 0, 0, 0};
    int dot = 0;
    for (int i = 0; i < (int)s.length(); i++) {
        if (s[i] == '.') dot++;
        else p[dot] = p[dot] * 10 + (s[i] - '0');
    }
    return (p[0] * 16777216) + (p[1] * 65536) + (p[2] * 256) + p[3];
}

void printIP(long long num) {
    cout << (num / 16777216) % 256 << "." << (num / 65536) % 256 << "."
         << (num / 256) % 256 << "." << num % 256;
}

void printSpanIP(range r) {
    if (r.isAny()) cout << "any";
    else {
        printIP(r.minVal);
        if (r.minVal != r.maxVal) { cout << " - "; printIP(r.maxVal); }
    }
}

void printAddr(range r) {
    if (r.isAny()) cout << "any";
    else if (r.minVal == r.maxVal) { cout << "host "; printIP(r.minVal); }
    else { printIP(r.minVal); cout << " "; printIP(r.size()); }
}

void printPort(range p) {
    if (p.minVal == 0 && p.maxVal == 65535) return;
    if (p.minVal == p.maxVal) cout << " eq " << p.minVal;
    else if (p.minVal == 0) cout << " lt " << p.maxVal + 1;
    else if (p.maxVal == 65535) cout << " gt " << p.minVal - 1;
    else cout << " range " << p.minVal << " " << p.maxVal;
}

// ---------------- Rule ----------------
class Rule {
public:
    int seq = 0;
    string action, protocol;
    range srcIP, dstIP, srcPort = range(0, 65535), dstPort = range(0, 65535);
    bool keep = true;

    long long width() { return srcIP.size() + dstIP.size(); }

    bool overlapsRule(Rule o) {
        return srcIP.overlaps(o.srcIP) && dstIP.overlaps(o.dstIP)
            && (protocol == "ip" || o.protocol == "ip" || protocol == o.protocol)
            && srcPort.overlaps(o.srcPort) && dstPort.overlaps(o.dstPort);
    }

    bool containsRule(Rule o) {
        return srcIP.contains(o.srcIP) && dstIP.contains(o.dstIP)
            && (protocol == "ip" || protocol == o.protocol)
            && srcPort.contains(o.srcPort) && dstPort.contains(o.dstPort);
    }

    bool conflictsWith(Rule o) { return action != o.action && overlapsRule(o); }

    void print() {
        cout << action << " " << protocol << " ";
        printAddr(srcIP); printPort(srcPort);
        cout << " ";
        printAddr(dstIP); printPort(dstPort);
    }
};

// ---------------- Input functions ----------------
void readEndpoint(range &ip, range &port, string &word) {
    if (word == "any") ip = range(0, 4294967295);
    else if (word == "host") {
        cin >> word;
        long long v = parseIP(word);
        ip = range(v, v);
    } else {
        string wc; cin >> wc;
        long long v = parseIP(word);
        ip = range(v, v + parseIP(wc));
    }

    cin >> word;
    if (word == "eq" || word == "lt" || word == "gt" || word == "range") {
        string op = word;
        long long p1, p2 = 0;
        if (op == "range") cin >> p1 >> p2;
        else cin >> p1;

        if (op == "eq") port = range(p1, p1);
        else if (op == "lt") port = range(0, p1 - 1);
        else if (op == "gt") port = range(p1 + 1, 65535);
        else port = range(p1, p2);
        cin >> word;
    }
}

int main() {
    // 1. Read ACL Input
    string aclName, word;
    cout << "1- ACL name/number:>> ";
    cin >> aclName;

    vector<Rule> rules;
    cout << "2- Paste ACL entries (type 'done' at the end):>>\n";
    cin >> word;

    while (word != "done") {
        Rule r;
        r.seq = stoi(word);
        cin >> r.action >> r.protocol >> word;
        readEndpoint(r.srcIP, r.srcPort, word);
        readEndpoint(r.dstIP, r.dstPort, word);
        rules.push_back(r);
    }

 // 2. Conflict Analysis & Reports
    int n = rules.size();
    cout << "\n=== REPORTS (" << aclName << ") ===\n";
    for (int i = 0; i < n; i++) {
        Rule &a = rules[i];
        if (!a.keep) continue;
        for (int j = i + 1; j < n; j++) {
            Rule &b = rules[j];
            if (!b.keep) continue;

            bool same = (a.action == b.action);
            bool aCoversB = a.containsRule(b);
            bool bCoversA = b.containsRule(a);

            if (aCoversB) {
                b.keep = false;
                cout << (same ? "Redundant: " : "Shadowed: ") << b.seq
                     << " by " << a.seq << (same ? " (removed)\n" : " (removed, check order)\n");
            } else if (bCoversA && same) {
                bool blocked = false;
                for (int k = i + 1; k < j; k++)
                    if (rules[k].keep && rules[k].conflictsWith(a)) { blocked = true; break; }
                if (!blocked) {
                    a.keep = false;
                    cout << "Backward Redundant: " << a.seq << " by " << b.seq << " (removed)\n";
                    break;
                }
            } else if (!bCoversA && a.conflictsWith(b)) {
                string p = (a.protocol == "ip") ? b.protocol : a.protocol;
                cout << "Overlap: " << a.seq << " " << a.action << " vs " << b.seq << " " << b.action
                     << " [" << p << " ";
                printSpanIP(sharedRange(a.srcIP, b.srcIP)); printPort(sharedRange(a.srcPort, b.srcPort));
                cout << " -> ";
                printSpanIP(sharedRange(a.dstIP, b.dstIP)); printPort(sharedRange(a.dstPort, b.dstPort));
                cout << "] (" << a.seq << " wins" << (a.action == "permit" ? ", review deny order" : "") << ")\n";
            }
        }
    }

    // 3. Collect kept rules and drop trailing "deny ip any any"
    vector<Rule> kept;
    for (int i = 0; i < n; i++)
        if (rules[i].keep) kept.push_back(rules[i]);

    if (!kept.empty()) {
        Rule &last = kept.back();
        if (last.action == "deny" && last.protocol == "ip" &&
            last.srcIP.isAny() && last.dstIP.isAny()) {
            cout << "Implicit Deny [Entry " << last.seq
                 << "]: Trailing 'deny ip any any' is redundant (removed).\n";
            kept.pop_back();
        }
    }

    // 4. Safe sort: most specific -> broadest without swapping conflicting pairs
    bool swapped = true;
    while (swapped) {
        swapped = false;
        for (int i = 0; i + 1 < (int)kept.size(); i++) {
            if (kept[i].width() > kept[i + 1].width() && !kept[i].conflictsWith(kept[i + 1])) {
                Rule temp = kept[i];
                kept[i] = kept[i + 1];
                kept[i + 1] = temp;
                swapped = true;
            }
        }
    }12

    // 5. Print Updated ACL CLI command
    cout << "\n======== UPDATED ACL (CLI command) ==========\n";
    cout << "no ip access-list extended " << aclName << "\n";
    cout << "ip access-list extended " << aclName << "\n";
    for (int i = 0; i < (int)kept.size(); i++) {
        cout << " " << (i + 1) * 10 << " ";
        kept[i].print();
        cout << "\n";
    }
    cout << "exit\n";
    return 0;
}
