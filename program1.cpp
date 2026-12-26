#include <iostream>
#include <string>
#include <vector>
using namespace std;

// ---------------- Tool Functions ----------------
void printIP(long long num) {
    cout << (num / 16777216) % 256 << "." << (num / 65536) % 256 << "."
         << (num / 256) % 256 << "." << num % 256;
}

// Turns "192.168.1.0" into a 64-bit number
long long parseIP(string s) {
    long long p[4] = {0, 0, 0, 0};
    int dot = 0;

    for (int i = 0; i < (int)s.length(); i++) {
        if (s[i] == '.') dot++;
        else p[dot] = p[dot] * 10 + (s[i] - '0');
    }
    return (p[0] * 16777216) + (p[1] * 65536) + (p[2] * 256) + p[3];
}

bool isPortOp(string w) {
    return w == "eq" || w == "lt" || w == "gt" || w == "range";
}

// ---------------- Range & Rule Classes ----------------
class range {
public:
    long long minVal, maxVal;

    range(long long lo = 0, long long hi = 0) : minVal(lo), maxVal(hi) {}
    bool isAny() { return minVal == 0 && maxVal == 4294967295; }
    bool overlaps(range o) { return minVal <= o.maxVal && o.minVal <= maxVal; }
    bool contains(range o) { return minVal <= o.minVal && maxVal >= o.maxVal; }
    long long size() { return maxVal - minVal; }
};

// Returns the overlapping part of two ranges: [max(start1, start2), min(end1, end2)]
range sharedRange(range a, range b) {
    long long lo = (b.minVal > a.minVal) ? b.minVal : a.minVal;
    long long hi = (b.maxVal < a.maxVal) ? b.maxVal : a.maxVal;
    return range(lo, hi);
}

// Prints a single IP or a "start - end" range in dotted-decimal
void printSpanIP(range r) {
    if (r.isAny()) cout << "any";
    else {
        printIP(r.minVal);
        if (r.minVal != r.maxVal) { cout << " - "; printIP(r.maxVal); }
    }
}

class Rule {
public:
    int seq = 0;
    string action;     // "permit" or "deny"
    string protocol;   // "ip", "icmp", "tcp", or "udp"
    range srcIP, dstIP, srcPort = range(0, 65535), dstPort = range(0, 65535);
    bool keep = true;
    long long width = 0;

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

    void print() {
        cout << action << " " << protocol << " ";
        printAddr(srcIP); printPort(srcPort);
        cout << " ";
        printAddr(dstIP); printPort(dstPort);
    }
};

// ---------------- Input Helpers ----------------
// Reads "any", "host IP", or "IP wildcard" and returns its IP range
range readAddress(string first) {
    if (first == "any") return range(0, 4294967295);

    if (first == "host") {
        string ipText; cin >> ipText;
        long long ip = parseIP(ipText);
        return range(ip, ip);
    }

    string wcText; cin >> wcText;
    long long ip = parseIP(first), wc = parseIP(wcText);
    return range(ip, ip + wc);
}

// Reads "eq P", "lt P", "gt P", or "range P1 P2" and returns its port range
range readPort(string op) {
    long long p1, p2 = 0;
    if (op == "range") cin >> p1 >> p2;
    else cin >> p1;

    if (op == "eq") return range(p1, p1);
    if (op == "lt") return range(0, p1 - 1);
    if (op == "gt") return range(p1 + 1, 65535);
    return range(p1, p2);
}

// Reads one endpoint (IP + optional port) and advances word to the next token
void readEndpoint(range &ip, range &port, string &word) {
    ip = readAddress(word);
    cin >> word;
    if (isPortOp(word)) {
        port = readPort(word);
        cin >> word;
    }
}

int main() {
    // ---------------- Step 2: Read ACL Input ----------------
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
        r.width = r.srcIP.size() + r.dstIP.size();
        rules.push_back(r);
    }

    // ---------------- Step 3: Conflict Analysis ----------------
    int n = rules.size();
    cout << "\n================ REPORTS ================\n";
    cout << "ACL: " << aclName << "\n";

    for (int i = 0; i < n; i++) {
        if (!rules[i].keep) continue;
        for (int j = i + 1; j < n; j++) {
            if (!rules[j].keep) continue;

            bool sameAction = (rules[i].action == rules[j].action);
            bool iCoversJ = rules[i].containsRule(rules[j]);
            bool jCoversI = rules[j].containsRule(rules[i]);

            if (iCoversJ && sameAction) {
                // Forward Redundancy: earlier rule covers later rule with same action
                rules[j].keep = false;
                cout << "Redundant [Entry " << rules[j].seq << "]: Already covered by entry "
                     << rules[i].seq << " (removed).\n";
            } else if (jCoversI && sameAction) {
                // Backward Redundancy: only remove rules[i] if no middle rule overrides it
                bool blocked = false;
                for (int k = i + 1; k < j; k++) {
                    if (rules[k].keep && rules[k].action != rules[i].action && rules[k].overlapsRule(rules[i])) {
                        blocked = true;
                        break;
                    }
                }
                if (!blocked) {
                    rules[i].keep = false;
                    cout << "Backward Redundant [Entry " << rules[i].seq << "]: Covered by later entry "
                         << rules[j].seq << " with no conflict in between (removed).\n";
                    break; // rules[i] is removed, so stop checking it against later rules
                }
            } else if (iCoversJ && !sameAction) {
                // Shadowing: earlier rule covers later rule with opposite action
                rules[j].keep = false;
                cout << "Shadowed [Entry " << rules[j].seq << "]: Blocked by earlier entry "
                     << rules[i].seq << " (removed). Verify if entry " << rules[j].seq
                     << " should sit above entry " << rules[i].seq << ".\n";
            } else if (rules[i].overlapsRule(rules[j]) && !iCoversJ && !jCoversI && !sameAction) {
                // Conflicting Overlap: partial overlap, opposite actions
                string sProto = (rules[i].protocol == "ip") ? rules[j].protocol : rules[i].protocol;
                cout << "Conflicting Overlap [Entry " << rules[i].seq << " " << rules[i].action
                     << " & Entry " << rules[j].seq << " " << rules[j].action << "]: "
                     << "Shared " << sProto << " traffic from ";
                printSpanIP(sharedRange(rules[i].srcIP, rules[j].srcIP));
                rules[i].printPort(sharedRange(rules[i].srcPort, rules[j].srcPort));
                cout << " to ";
                printSpanIP(sharedRange(rules[i].dstIP, rules[j].dstIP));
                rules[i].printPort(sharedRange(rules[i].dstPort, rules[j].dstPort));
                cout << ". Entry " << rules[i].seq << " wins on the overlap.\n";
            }
        }
    }

    // Remove a trailing blanket "deny ip any any"
    for (int i = n - 1; i >= 0; i--) {
        if (rules[i].keep) {
            if (rules[i].action == "deny" && rules[i].protocol == "ip" &&
                rules[i].srcIP.isAny() && rules[i].dstIP.isAny()) {
                rules[i].keep = false;
                cout << "Implicit Deny [Entry " << rules[i].seq
                     << "]: Trailing 'deny ip any any' is redundant (removed).\n";
            }
            break;
        }
    }

    // ---------------- Step 4: Suggested ACL & IOS CLI Output ----------------
    // 1. Copy indices of kept rules
    vector<int> suggested;
    for (int i = 0; i < n; i++)
        if (rules[i].keep) suggested.push_back(i);

    // 2. Bubble sort: smallest width (most specific) -> largest width (broadest)
    int sCount = suggested.size();
    for (int pass = 0; pass < sCount - 1; pass++)
        for (int i = 0; i < sCount - 1 - pass; i++)
            if (rules[suggested[i]].width > rules[suggested[i + 1]].width) {
                int temp = suggested[i];
                suggested[i] = suggested[i + 1];
                suggested[i + 1] = temp;
            }

    // 3. Move each conflicting deny above its earliest conflicting earlier permit
    //    (shifts down instead of pairwise swaps so intermediate rules stay sorted)
    for (int d = 0; d < n; d++) {
        if (!rules[d].keep || rules[d].action != "deny") continue;

        int posD = -1;
        for (int i = 0; i < sCount; i++)
            if (suggested[i] == d) { posD = i; break; }

        int targetPos = posD;
        vector<int> affected;
        for (int i = 0; i < posD; i++) {
            int p =lists suggested[i];
            if (p < d && rules[p].action == "permit" &&
                rules[p].overlapsRule(rules[d]) && !rules[d].containsRule(rules[p])) {
                if (i < targetPos) targetPos = i;
                affected.push_back(rules[p].seq);
            }
        }

        if (targetPos < posD) {
            for (int i = posD; i > targetPos; i--) suggested[i] = suggested[i - 1];
            suggested[targetPos] = d;

            cout << "\nNote: Moved original entry " << rules[d].seq
                 << " (deny) above conflicting permit "
                 << (affected.size() == 1 ? "entry " : "entries ");
            for (int k = 0; k < (int)affected.size(); k++)
                cout << (k > 0 ? ", " : "") << affected[k];
            cout << " in Suggested ACL below. Review before applying.\n";

            // Flag any permit placed below deny that deny now completely shadows
            for (int i = targetPos + 1; i <= posD; i++) {
                int p = suggested[i];
                if (rules[p].action == "permit" && rules[d].containsRule(rules[p]))
                    cout << "Warning: Moving entry " << rules[d].seq
                         << " up places it above permit entry " << rules[p].seq
                         << " (now shadowed in Suggested ACL). Review before applying.\n";
            }
        }
    }

    // 4. Print Suggested ACL (renumbered in steps of 10)
    cout << "\n============= SUGGESTED ACL =============\n";
    int newSeq = 10;
    for (int i = 0; i < sCount; i++, newSeq += 10) {
        cout << newSeq << " "; rules[suggested[i]].print(); cout << "\n";
    }

    // 5. Print Updated ACL as ready-to-paste Cisco IOS CLI commands (original order)
    cout << "\n======== UPDATED ACL (IOS CLI) ==========\n";
    cout << "no ip access-list extended " << aclName << "\n";
    cout << "ip access-list extended " << aclName << "\n";
    newSeq = 10;
    for (int i = 0; i < n; i++)
        if (rules[i].keep) {
            cout << " " << newSeq << " "; rules[i].print(); cout << "\n";
            newSeq += 10;
        }
    cout << "exit\n";
    return 0;
}