// Package emailtemplate renders the subject and content of the emails the service sends, from
// built-in English templates that an operator can replace with their own files.
//
// A directory of templates holds up to three files per email kind: <kind>.subject.txt (one line),
// <kind>.txt (the plain-text content) and, optionally, <kind>.html (an HTML version, sent along
// with the text). A missing file keeps the built-in one. Subjects and text use text/template; HTML
// uses html/template, which escapes the values it inserts.
package emailtemplate

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"strings"
	texttemplate "text/template"
)

// Kind names an email the service sends, and the files of its templates.
type Kind string

// The emails the service sends.
const (
	// Confirmation confirms the address given at sign-up.
	Confirmation Kind = "confirmation"
	// Recovery lets the user choose a new password.
	Recovery Kind = "recovery"
	// MagicLink signs the user in without a password.
	MagicLink Kind = "magic_link"
	// EmailChange goes to the new address of an email change, which it confirms.
	EmailChange Kind = "email_change"
	// EmailChangeCurrent goes to the current address of a secure email change, which must
	// confirm it too.
	EmailChangeCurrent Kind = "email_change_current"
	// Invite lets an invited user create their account.
	Invite Kind = "invite"
	// EmailChangeNotice warns the current address of an email change; it carries no link.
	EmailChangeNotice Kind = "email_change_notice"
	// Reauthentication carries the code a signed-in user sends to change their password or
	// address; it carries no link.
	Reauthentication Kind = "reauthentication"
)

// Kinds lists every kind, in the order documentation and errors present them.
var Kinds = []Kind{Confirmation, Recovery, MagicLink, EmailChange, Invite, EmailChangeNotice, Reauthentication, EmailChangeCurrent}

// carriesLink reports whether emails of this kind carry a link and a code, which their text must
// show: without them, the email is of no use to its recipient.
func (kind Kind) carriesLink() bool {
	return kind != EmailChangeNotice
}

// Data are the values a template can show.
type Data struct {
	// Email is the account's address: the recipient, except for EmailChange, which goes to
	// NewEmail. It is empty for an anonymous user who confirms their first address.
	Email string
	// NewEmail is the requested address, for EmailChange, EmailChangeCurrent and EmailChangeNotice.
	NewEmail string
	// Link opens the application with the token; empty for EmailChangeNotice and Reauthentication.
	Link string
	// Code is the six-digit code, to type instead of opening the link; empty for EmailChangeNotice.
	Code string
	// SiteURL is the application page that links open (SITE_URL).
	SiteURL string
}

// Email is a rendered email.
type Email struct {
	Subject string
	Text    string
	// HTML is empty when the kind has no HTML template.
	HTML string
}

// File name suffixes.
const (
	subjectSuffix = ".subject.txt"
	textSuffix    = ".txt"
	htmlSuffix    = ".html"
)

// templates are the templates of one kind.
type templates struct {
	subject *texttemplate.Template
	text    *texttemplate.Template
	// html is nil without an HTML version.
	html *htmltemplate.Template
}

// Set holds the templates of every kind.
type Set struct {
	templates map[Kind]templates
}

//go:embed defaults/*.txt
var defaultFiles embed.FS

// Default returns the built-in templates: plain text, in English.
func Default() *Set {
	defaults, err := fs.Sub(defaultFiles, "defaults")
	if err != nil {
		panic(fmt.Sprintf("built-in email templates: %v", err))
	}
	set, err := load(defaults, nil)
	if err != nil {
		panic(fmt.Sprintf("built-in email templates: %v", err))
	}
	return set
}

// Load reads the templates in directory, which replace the built-in ones file by file, and checks
// that each renders. It reports every problem at once. A file whose name is not that of a template
// is an error, so that a misspelt name does not leave the built-in template in place unnoticed;
// names starting with a dot are ignored, such as those Kubernetes adds to a mounted ConfigMap.
func Load(directory fs.FS) (*Set, error) {
	return load(directory, Default())
}

func load(directory fs.FS, base *Set) (*Set, error) {
	entries, err := fs.ReadDir(directory, ".")
	if err != nil {
		return nil, fmt.Errorf("list email templates: %w", err)
	}
	files := map[string]string{}
	var problems []error
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !knownFileName(name) {
			problems = append(problems, fmt.Errorf("%s is not an email template: expected <kind>.subject.txt, <kind>.txt or <kind>.html, where <kind> is one of %s", name, kindList()))
			continue
		}
		content, err := fs.ReadFile(directory, name)
		if err != nil {
			problems = append(problems, fmt.Errorf("read %s: %w", name, err))
			continue
		}
		files[name] = string(content)
	}

	set := &Set{templates: map[Kind]templates{}}
	for _, kind := range Kinds {
		kindTemplates, kindProblems := parseKind(kind, files, base)
		problems = append(problems, kindProblems...)
		set.templates[kind] = kindTemplates
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return set, nil
}

func knownFileName(name string) bool {
	for _, kind := range Kinds {
		for _, suffix := range []string{subjectSuffix, textSuffix, htmlSuffix} {
			if name == string(kind)+suffix {
				return true
			}
		}
	}
	return false
}

func kindList() string {
	names := make([]string, len(Kinds))
	for index, kind := range Kinds {
		names[index] = string(kind)
	}
	return strings.Join(names, ", ")
}

// parseKind parses the files of one kind, falls back to base for the missing ones, and renders
// them once with sample values, so that a template that cannot render stops the service at startup
// rather than losing emails later.
func parseKind(kind Kind, files map[string]string, base *Set) (templates, []error) {
	var result templates
	var problems []error
	if base != nil {
		result = base.templates[kind]
	}

	subjectName, textName, htmlName := string(kind)+subjectSuffix, string(kind)+textSuffix, string(kind)+htmlSuffix
	if content, found := files[subjectName]; found {
		parsed, err := texttemplate.New(subjectName).Option("missingkey=error").Parse(content)
		if err != nil {
			problems = append(problems, err)
		}
		result.subject = parsed
	}
	if content, found := files[textName]; found {
		parsed, err := texttemplate.New(textName).Option("missingkey=error").Parse(content)
		if err != nil {
			problems = append(problems, err)
		}
		result.text = parsed
	}
	if content, found := files[htmlName]; found {
		if _, textFound := files[textName]; !textFound {
			// The text goes with the HTML, for mail clients that do not show HTML: the built-in
			// English text would not match a customised HTML version.
			problems = append(problems, fmt.Errorf("%s needs %s too, the text version of the same email", htmlName, textName))
		}
		parsed, err := htmltemplate.New(htmlName).Option("missingkey=error").Parse(content)
		if err != nil {
			problems = append(problems, err)
		}
		result.html = parsed
	}
	if len(problems) > 0 {
		return templates{}, problems
	}
	// Only the built-in set, which has no base, can lack a file.
	if result.subject == nil || result.text == nil {
		return templates{}, []error{fmt.Errorf("%s needs %s and %s", kind, subjectName, textName)}
	}

	return result, checkRenders(kind, result)
}

// sample are the values templates are tried with at startup.
var sample = Data{
	Email:    "alice@example.com",
	NewEmail: "alice@example.org",
	Link:     "https://app.example.com/auth/callback?token=sample-token&type=signup",
	Code:     "123456",
	SiteURL:  "https://app.example.com/auth/callback",
}

func checkRenders(kind Kind, kindTemplates templates) []error {
	email, err := kindTemplates.render(sample)
	if err != nil {
		return []error{err}
	}
	var problems []error
	switch {
	case email.Subject == "":
		problems = append(problems, fmt.Errorf("%s%s gives an empty subject", kind, subjectSuffix))
	case strings.ContainsAny(email.Subject, "\r\n"):
		problems = append(problems, fmt.Errorf("%s%s gives a subject on several lines", kind, subjectSuffix))
	}
	if kind.carriesLink() && !strings.Contains(email.Text, sample.Link) && !strings.Contains(email.Text, sample.Code) {
		problems = append(problems, fmt.Errorf("%s%s shows neither {{.Link}} nor {{.Code}}: the recipient could not use the email", kind, textSuffix))
	}
	return problems
}

// Render returns the email of this kind for these values.
func (set *Set) Render(kind Kind, data Data) (Email, error) {
	kindTemplates, found := set.templates[kind]
	if !found {
		return Email{}, fmt.Errorf("unknown email kind %q", kind)
	}
	return kindTemplates.render(data)
}

func (kindTemplates templates) render(data Data) (Email, error) {
	var subject, text, html bytes.Buffer
	if err := kindTemplates.subject.Execute(&subject, data); err != nil {
		return Email{}, fmt.Errorf("render subject: %w", err)
	}
	if err := kindTemplates.text.Execute(&text, data); err != nil {
		return Email{}, fmt.Errorf("render text: %w", err)
	}
	if kindTemplates.html != nil {
		if err := kindTemplates.html.Execute(&html, data); err != nil {
			return Email{}, fmt.Errorf("render HTML: %w", err)
		}
	}
	// The subject file usually ends with a line break, which is not part of the subject. A break
	// inside it would make a header of its own: the email is refused when it is sent.
	return Email{Subject: strings.TrimSpace(subject.String()), Text: text.String(), HTML: html.String()}, nil
}
