import Foundation

/// What a detection name means, in plain words.
///
/// ClamAV names look like `Win.Trojan.Agent-123456-0`: the system it targets,
/// the kind of malware, then a family name.
public struct ThreatExplanation: Equatable, Sendable {
    public var title: String
    public var detail: String
    /// Who the malware was written for, when the name says so.
    public var platformNote: String?

    private static let kinds: [(words: [String], title: String, detail: String)] = [
        (["ransomware"], "Ransomware", "Locks your files and asks for money to unlock them."),
        (["coinminer", "miner"], "Coin miner", "Uses your Mac to make cryptocurrency for someone else, which slows it down."),
        (["keylogger"], "Keylogger", "Records what you type, including passwords."),
        (["spyware", "infostealer", "stealer"], "Spyware", "Collects passwords, files or other private information and sends it to someone else."),
        (["phishing"], "Phishing", "Pretends to be a company or person you trust so you'll hand over passwords or money."),
        (["backdoor", "rootkit", "rat"], "Backdoor", "Lets someone else control the computer without you knowing."),
        (["dropper", "downloader", "loader"], "Downloader", "Small program that fetches and installs other malware."),
        (["exploit"], "Exploit", "Uses a flaw in an app or in the system to run without permission."),
        (["worm"], "Worm", "Copies itself to other computers."),
        (["virus"], "Virus", "Attaches itself to other files and spreads when they're opened."),
        (["adware"], "Adware", "Shows extra ads or changes your browser settings."),
        (["trojan"], "Trojan", "Pretends to be something useful but does something harmful once it's opened."),
        (["tool", "hacktool"], "Hacking tool", "A tool often used in attacks. Security professionals use some of them too."),
        (["packed", "packer"], "Disguised program", "Packed in a way malware often uses to avoid being noticed. Some ordinary apps do this too."),
        (["malware"], "Malware", "Matches known malware. The name doesn't say what it does.")
    ]

    private static let platforms: [String: String] = [
        "win": "It was written for Windows, so it can't normally run on a Mac. Don't pass it on to anyone.",
        "osx": "It was written for the Mac.",
        "macos": "It was written for the Mac.",
        "unix": "It was written for Linux and similar systems.",
        "andr": "It was written for Android phones.",
        "multios": "It can run on more than one system, possibly including the Mac.",
        "java": "It runs in Java, which few Macs have.",
        "doc": "It's hidden in an Office document and usually needs you to turn on macros.",
        "xls": "It's hidden in an Office document and usually needs you to turn on macros.",
        "rtf": "It's hidden in a document.",
        "pdf": "It's hidden in a PDF.",
        "html": "It's a web page or an email.",
        "js": "It's a script, often from a web page or an email.",
        "email": "It's an email."
    ]

    public init(signature: String) {
        let name = signature.lowercased()
        if name.hasPrefix("yara:") {
            self.init(
                title: "Matches one of your YARA rules",
                detail: "ClamAV Studio doesn't know what the rule looks for. Check the rule file to see what it means."
            )
            return
        }
        if name.contains("eicar") || name.hasPrefix("clamav.test") {
            self.init(
                title: "Test file",
                detail: "A harmless file made for checking that antivirus apps work. It can't do anything."
            )
            return
        }

        let words = name.split { !$0.isLetter && !$0.isNumber }.map(String.init)
        let isUnwanted = words.first == "pua"
        let platform = words.dropFirst(isUnwanted ? 1 : 0).first.flatMap { Self.platforms[$0] }
        // The family name comes last and can contain any word, so leave it out.
        let described = Set(words.prefix(isUnwanted ? 3 : 2))
        let kind = Self.kinds.first { !described.isDisjoint(with: $0.words) }

        if isUnwanted {
            self.init(
                title: kind.map { "Unwanted app: \($0.title.lowercased())" } ?? "Unwanted app",
                detail: "\(kind?.detail ?? "Not malware, but something many people wouldn't want.") If you installed it on purpose, you can ignore it.",
                platformNote: platform
            )
        } else if words.first == "heuristics" {
            self.init(
                title: kind?.title ?? "Looks suspicious",
                detail: "\(kind.map { $0.detail + " " } ?? "")ClamAV noticed something unusual instead of matching known malware, so this could be a false alarm."
            )
        } else {
            self.init(
                title: kind?.title ?? "Known threat",
                detail: kind?.detail ?? "Matches something in ClamAV's malware definitions. The name doesn't say what it does.",
                platformNote: platform
            )
        }
    }

    private init(title: String, detail: String, platformNote: String? = nil) {
        self.title = title
        self.detail = detail
        self.platformNote = platformNote
    }

    /// The report for a file with this SHA-256, if VirusTotal has one. Only
    /// the hash is in the address, never the file or its name.
    public static func virusTotalURL(sha256: String) -> URL? {
        guard sha256.count == 64, sha256.allSatisfy(\.isHexDigit) else { return nil }
        return URL(string: "https://www.virustotal.com/gui/file/\(sha256.lowercased())")
    }
}
