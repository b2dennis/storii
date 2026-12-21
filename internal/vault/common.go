package vault

import "strings"

// commonPasswords is testdata/common-passwords.txt. Every client keeps a copy, and the tests check it matches.
var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
abc abcd abcde abcdef abcdefg abcdefgh access admin administrator andrew apple april asdf asdfgh asdfghjkl
ashley august autumn azerty bailey banana baseball basel basketball batman bern bienvenue bitwarden buster
butterfly changeme charlie cheese chocolate ciao computer contrasena cookie daniel december default dezember
dragon engel facebook februar february ferrari flower football freedom fruehling fuckoff fuckyou fussball
geneve genf ginger golf google guest hallo harley hase hello herbst hockey hola hunter ichliebedich iloveu
iloveyou instagram internet januar january jennifer jessica jetaime jordan joshua juli july june juni killer
lastpass letmein liebe linux login love lovely loveyou luzern maerz maggie march master matrix maus michael
microsoft money monkey motdepasse mustang ninja nothing november october oktober onepassword orange pass
passw passwd password passwort pepper pikachu pokemon porsche princess qazwsx qwe qwer qwerty qwertyu
qwertyuiop qwertz qwertzu qwertzuiop rainbow robert root samsung schatz schatzi schweiz secret secure
security september shadow soccer sommer spiderman spring starwars storii suisse summer sunshine superman
svizzera switzerland tennis test tester testing thomas tigger trustno user welcome whatever willkommen
windows winter yxcvbnm zuerich zurich zxcvbnm`) {
		m[w] = true
	}
	return m
}()

// leet undoes the usual letter swaps.
var leet = map[rune]rune{'@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't'}

// Common reports whether a password is a well-known one with small changes: lowercased (ASCII only), with the digits
// and symbols at both ends cut off and leetspeak undone in what's left, it is on the list. "P@ssw0rd2024!" is common.
func Common(pw string) bool {
	r := []rune(pw)
	for i, c := range r {
		if c >= 'A' && c <= 'Z' {
			r[i] = c + 32
		}
	}
	letter := func(c rune) bool { return c >= 'a' && c <= 'z' }
	for len(r) > 0 && !letter(r[0]) {
		r = r[1:]
	}
	for len(r) > 0 && !letter(r[len(r)-1]) {
		r = r[:len(r)-1]
	}
	for i, c := range r {
		if l, ok := leet[c]; ok {
			r[i] = l
		}
	}
	return commonPasswords[string(r)]
}
