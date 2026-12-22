import Foundation
import Testing
@testable import StoriiCore

private func file(_ name: String) throws -> Data { try Data(contentsOf: testdata.appendingPathComponent("import/" + name)) }

@Suite struct FileImportTests {
    @Test func bitwarden() throws { try checkCases(FileImport.parse(file("bitwarden.json")), "bitwarden-cases.json") }

    @Test(arguments: ["1password.json", "1password.1pux"])
    func onePassword(name: String) throws { try checkCases(FileImport.parse(file(name)), "1password-cases.json") }

    @Test func passwordCSV() throws {
        let cases = try json("import/cases.json")
        let existing = try (cases["existing"] as! [String: Any]).mapValues(item)
        let parsed = try FileImport.parse(file("google.csv"))
        var n = 0
        let plan = Import.build(existing: existing, parsed, newId: { n += 1; return "new-\(n)" })
        let rows = cases["rows"] as! [[String: Any]]
        try #require(rows.count == plan.lines.count)
        for (i, w) in rows.enumerated() {
            let got = plan.lines[i], row = Comment(rawValue: "row \(i + 1)")
            #expect(got.action.rawValue == w["action"] as? String, row)
            if got.action == .username {
                #expect(got.id == w["id"] as? String && plan[got.id!]?.field("username") == w["username"] as? String, row)
            }
            guard got.action == .add else { continue }
            let it = try #require(plan[got.id!])
            #expect(it.name == w["name"] as? String && it.field("username") == w["username"] as? String, row)
            #expect(it.field("password") == w["password"] as? String && it.notes ?? "" == w["notes"] as? String ?? "", row)
            #expect(got.differs == (w["differs"] as? Bool ?? false), row)
            if let c = w["context"] as? String {
                #expect(it.contexts == [c], row)
            } else if let e = w["new_context"] {
                let want = try item(e), c = try #require(it.contexts.first.flatMap { plan[$0] })
                #expect(c.name == want.name && c.contextType == want.contextType && c.urls == want.urls && c.androidPackages == want.androidPackages, row)
            } else {
                #expect(it.contexts.isEmpty, row)
            }
        }
        var after = existing
        for (id, it) in plan.writes { after[id] = it }
        #expect(Import.build(existing: after, parsed, newId: { "x" }).writes.isEmpty)
    }

    /// Matching used to scan the vault per login: 3000 took most of a minute.
    @Test func bigImport() throws {
        let csv = "name,url,username,password\n" + (0..<3000).map { "Site \($0),https://site\($0).example.com/,user,pw-\($0)" }.joined(separator: "\n")
        let parsed = try FileImport.parse(Data(csv.utf8))
        var items: [String: Item] = [:], n = 0
        let took = ContinuousClock().measure {
            for (id, it) in Import.build(existing: [:], parsed, newId: { n += 1; return "new-\(n)" }).writes { items[id] = it }
            #expect(Import.build(existing: items, parsed, newId: { "x" }).count(.skip) == 3000)
        }
        #expect(items.count == 6000)
        #expect(took < .seconds(10))
    }

    @Test func csvRecords() {
        #expect(FileImport.records("a,b\r\n\"x,1\",\"say \"\"hi\"\"\"\n\n\"two\nlines\",\n,") == [["a", "b"], ["x,1", "say \"hi\""], ["two\nlines", ""], ["", ""]])
        #expect(FileImport.records("").isEmpty)
    }

    @Test func otherFiles() throws {
        for bad in ["", "hello", "{}", "[1]", #"{"accounts":[]}"#, "PK\u{3}\u{4}broken", "name,url\na,b", #"{"encrypted":true,"data":"x"}"#] {
            #expect(throws: Import.NotAnExport.self, Comment(rawValue: bad)) { try FileImport.parse(Data(bad.utf8)) }
        }
        #expect(throws: Import.NotAnExport.self) { try FileImport.parse(file("cxf.json")) }
        #expect(throws: Import.NotAnExport.self) { try FileImport.parse(Data([0xFF, 0xFE, 0x00, 0x01])) }
    }

    /// Damaged zips give an error or nothing, never a crash.
    @Test func damagedZip() throws {
        let good = try file("1password.1pux")
        #expect(try Zip.entry("missing", in: good) == nil)
        for cut in stride(from: 4, to: good.count, by: 37) { #expect(throws: (any Error).self) { try Zip.entry("export.data", in: good.prefix(cut)) } }
        var g = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            var d = good
            d[Int.random(in: 4..<d.count, using: &g)] ^= UInt8.random(in: 1...255, using: &g)
            _ = try? Zip.entry("export.data", in: d)
        }
    }
}
