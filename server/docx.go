package server

// docx.go — minimal OOXML .docx generator (professional penetration test report edition).
// No external dependencies: archive/zip + hand-written WordprocessingML.
// Follows industry delivery templates: tabular cover, TOC field, classification in the
// header, page numbers in the footer, brand-colored heading system, severity-colored
// vulnerability sections, proportional screenshots, code boxes, summary tables.

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
)

// Brand colors (report system): primary dark green + neutral grays; severity colors follow industry convention.
const (
	docxBrandColor  = "006B54" // primary: dark green (headings/table headers/rules)
	docxInkColor    = "1A1A1A" // near-black body text
	docxGrayColor   = "595959" // auxiliary gray (captions/footer)
	docxLineGray    = "C9D2D8" // table rules
	docxCodeBg      = "F6F8FA" // code box background
	docxCodeBorder  = "D0D7DE" // code box border
	docxMetaLabelBg = "EEF3F1" // cover info table label background
)

// Severity colors (bracketed vulnerability heading labels, severity column of summary tables).
var sevColor = map[string]string{
	"critical": "B30000", "high": "E02E2E", "medium": "E8890C", "low": "2E7CD6", "info": "808080",
	// Legacy aliases: reports generated before the UI moved to English stored severity labels
	// in the source language, and re-rendering those records must still colour them.
	"严重": "B30000", "高": "E02E2E", "中": "E8890C", "低": "2E7CD6", "信息": "808080",
}

func sevColorOf(label string) string {
	if c, ok := sevColor[label]; ok {
		return c
	}
	return docxInkColor
}

// Docx is a Word document under construction.
type Docx struct {
	body   strings.Builder
	images []docxImage // images pending embedding
	header string      // right-side text of each page header (classification marking etc.); empty = default classification
}

// SetHeader sets the right-side text of each page header (classification marking). The left side is fixed to the report name.
func (d *Docx) SetHeader(text string) *Docx {
	d.header = strings.TrimSpace(text)
	return d
}

type docxImage struct {
	rID   string
	name  string
	bytes []byte
}

// NewDocx creates an empty document (A4 portrait).
func NewDocx() *Docx { return &Docx{} }

// ---------- low-level run helpers ----------

func runText(text, color string, bold bool, szHalf int, fontEast string) string {
	rPr := `<w:rPr>`
	if fontEast != "" {
		rPr += fmt.Sprintf(`<w:rFonts w:eastAsia="%s" w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>`, fontEast)
	}
	if bold {
		rPr += `<w:b/>`
	}
	if color != "" && color != docxInkColor {
		rPr += fmt.Sprintf(`<w:color w:val="%s"/>`, color)
	}
	if szHalf > 0 {
		rPr += fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, szHalf, szHalf)
	}
	rPr += `</w:rPr>`
	return fmt.Sprintf(`<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>`, rPr, xmlEscape(text))
}

// ---------- structural elements ----------

// CoverPage professional cover: system name + large report-type title + info table + bottom copyright.
func (d *Docx) CoverPage(sysName, docType string, meta [][2]string, copyright string) *Docx {
	for i := 0; i < 5; i++ {
		d.body.WriteString(`<w:p/>`)
	}
	d.body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:after="240"/></w:pPr>`)
	d.body.WriteString(runText(sysName, "333333", false, 52, "SimHei"))
	d.body.WriteString(`</w:p>`)
	d.body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:after="120"/></w:pPr>`)
	d.body.WriteString(runText(docType, docxBrandColor, true, 88, "SimHei"))
	d.body.WriteString(`</w:p>`)
	d.body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/></w:pPr>`)
	d.body.WriteString(runText("Penetration Test Report", docxGrayColor, false, 21, ""))
	d.body.WriteString(`</w:p>`)
	for i := 0; i < 5; i++ {
		d.body.WriteString(`<w:p/>`)
	}
	if len(meta) > 0 {
		d.body.WriteString(`<w:tbl><w:tblPr><w:jc w:val="center"/><w:tblW w:w="5880" w:type="dxa"/><w:tblBorders>`)
		for _, edge := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
			d.body.WriteString(fmt.Sprintf(`<w:%s w:val="single" w:sz="4" w:color="%s"/>`, edge, docxLineGray))
		}
		d.body.WriteString(`</w:tblBorders></w:tblPr><w:tblGrid><w:gridCol w:w="2200"/><w:gridCol w:w="3680"/></w:tblGrid>`)
		for _, kv := range meta {
			d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="2200" w:type="dxa"/><w:shd w:val="clear" w:fill="%s"/></w:tcPr><w:p><w:pPr><w:spacing w:before="60" w:after="60"/></w:pPr>%s</w:p></w:tc>`,
				docxMetaLabelBg, runText("■ "+kv[0], docxInkColor, true, 21, "SimSun")))
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="3680" w:type="dxa"/></w:tcPr><w:p><w:pPr><w:spacing w:before="60" w:after="60"/></w:pPr>%s</w:p></w:tc>`,
				runText(kv[1], docxInkColor, false, 21, "SimSun")))
			d.body.WriteString(`</w:tr>`)
		}
		d.body.WriteString(`</w:tbl>`)
	}
	for i := 0; i < 6; i++ {
		d.body.WriteString(`<w:p/>`)
	}
	if copyright != "" {
		d.body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/></w:pPr>`)
		d.body.WriteString(runText(copyright, docxGrayColor, false, 18, "SimSun"))
		d.body.WriteString(`</w:p>`)
	}
	d.PageBreak()
	return d
}

// TOCPage table of contents page: TOC field (Word prompts to update fields and generate page numbers after opening).
func (d *Docx) TOCPage() *Docx {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="120" w:after="240"/></w:pPr>`)
	d.body.WriteString(runText("Table of Contents", docxBrandColor, true, 32, "SimHei"))
	d.body.WriteString(`</w:p>`)
	d.body.WriteString(`<w:p><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>`)
	d.body.WriteString(`<w:r><w:instrText xml:space="preserve"> TOC \o "1-2" \h \z \u </w:instrText></w:r>`)
	d.body.WriteString(`<w:r><w:fldChar w:fldCharType="separate"/></w:r>`)
	d.body.WriteString(runText("(The TOC is a field: update fields when prompted after opening, or select all and press F9, to generate a TOC with page numbers.)", docxGrayColor, false, 18, "SimSun"))
	d.body.WriteString(`<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>`)
	d.PageBreak()
	return d
}

// Heading adds a heading (level 1-4, brand-color style; enters the TOC outline).
func (d *Docx) Heading(level int, text string) *Docx {
	style := fmt.Sprintf("Heading%d", level)
	d.body.WriteString(fmt.Sprintf(
		`<w:p><w:pPr><w:pStyle w:val="%s"/></w:pPr>%s</w:p>`,
		style, runText(text, "", true, 0, "")))
	return d
}

// VulnHeading vulnerability section heading: number + severity-colored brackets + name (Heading2 style, enters the TOC).
func (d *Docx) VulnHeading(numIdx int, sev, title string) *Docx {
	d.body.WriteString(`<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>`)
	d.body.WriteString(runText(fmt.Sprintf("3.%d ", numIdx), "", true, 0, ""))
	d.body.WriteString(runText(fmt.Sprintf("[%s]", sev), sevColorOf(sev), true, 0, ""))
	d.body.WriteString(runText(title, "", true, 0, ""))
	d.body.WriteString(`</w:p>`)
	return d
}

// Paragraph adds a body paragraph (supports inline **bold** markup; justified, 1.3 line spacing).
func (d *Docx) Paragraph(text string) *Docx {
	d.body.WriteString(`<w:p><w:pPr><w:jc w:val="both"/><w:spacing w:line="312" w:lineRule="auto"/></w:pPr>`)
	d.body.WriteString(runsFromMarkdown(text))
	d.body.WriteString(`</w:p>`)
	return d
}

// GoalLine goal/scope text line: numbered lines (1) 2)…, ①, -, •) get a left indent; for
// long-token cases use left alignment (jc both stretches long unbroken strings to huge tracking).
func (d *Docx) GoalLine(text string) *Docx {
	indent := ""
	if r := []rune(text); len(r) > 1 {
		c, c2 := r[0], r[1]
		numbered := (c >= '0' && c <= '9' && (c2 == ')' || c2 == '.' || c2 == '、'))
		bullet := c == '-' || c == '•' || c == '①' || c == '·' // bullet markers such as -, •, ①, ·
		if numbered || bullet {
			indent = `<w:ind w:left="360"/>`
		}
	}
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:line="312" w:lineRule="auto"/>` + indent + `</w:pPr>`)
	d.body.WriteString(runsFromMarkdown(text))
	d.body.WriteString(`</w:p>`)
	return d
}

// FieldLine field line: bold dark label + regular content ("Vulnerability description: xxx").
func (d *Docx) FieldLine(label, text string) *Docx {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="160" w:after="80" w:line="312" w:lineRule="auto"/><w:keepNext/></w:pPr>`)
	d.body.WriteString(runText(label, "262626", true, 24, "SimSun"))
	if text != "" {
		d.body.WriteString(runText(text, docxInkColor, false, 24, "SimSun"))
	}
	d.body.WriteString(`</w:p>`)
	return d
}

// CodeBlock message/code box: single-cell table, gray background with thin border, Consolas 8.5pt.
func (d *Docx) CodeBlock(text string) *Docx {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) == 0 {
		return d
	}
	if len(lines) > 400 {
		lines = append(lines[:400], "…(content too long, truncated)")
	}
	d.body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
	for _, edge := range []string{"top", "left", "bottom", "right"} {
		d.body.WriteString(fmt.Sprintf(`<w:%s w:val="single" w:sz="4" w:color="%s"/>`, edge, docxCodeBorder))
	}
	d.body.WriteString(`</w:tblBorders><w:tblCellMar><w:top w:w="80" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid><w:gridCol w:w="9062"/></w:tblGrid>`)
	d.body.WriteString(fmt.Sprintf(`<w:tr><w:tc><w:tcPr><w:shd w:val="clear" w:fill="%s"/></w:tcPr>`, docxCodeBg))
	for _, ln := range lines {
		if ln == "" {
			ln = " "
		}
		d.body.WriteString(fmt.Sprintf(
			`<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="SimSun"/><w:sz w:val="17"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="SimSun"/><w:sz w:val="17"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r></w:p>`,
			xmlEscape(ln)))
	}
	d.body.WriteString(`</w:tc></w:tr></w:tbl><w:p><w:pPr><w:spacing w:after="0"/></w:pPr></w:p>`)
	return d
}

// CellSpec rich cell (for summary tables: severity coloring etc.).
type CellSpec struct {
	Text  string
	Color string
	Bold  bool
}

// Table standard table: brand-colored header row (white text) + thin gray rules.
func (d *Docx) Table(headers []string, rows [][]string) *Docx {
	rich := make([][]CellSpec, 0, len(rows))
	for _, r := range rows {
		cr := make([]CellSpec, len(r))
		for i, c := range r {
			cr[i] = CellSpec{Text: c}
		}
		rich = append(rich, cr)
	}
	return d.TableRich(headers, rich)
}

// TableRich rich-cell table (supports per-cell color/bold).
func (d *Docx) TableRich(headers []string, rows [][]CellSpec) *Docx {
	d.body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
	for _, edge := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		d.body.WriteString(fmt.Sprintf(`<w:%s w:val="single" w:sz="4" w:color="%s"/>`, edge, docxLineGray))
	}
	d.body.WriteString(`</w:tblBorders><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr>`)
	nCols := len(headers)
	if nCols == 0 {
		nCols = 1
	}
	colW := 9062 / nCols
	d.body.WriteString(`<w:tblGrid>`)
	for i := 0; i < nCols; i++ {
		d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, colW))
	}
	d.body.WriteString(`</w:tblGrid>`)
	d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>`)
	for _, h := range headers {
		d.body.WriteString(fmt.Sprintf(
			`<w:tc><w:tcPr><w:shd w:val="clear" w:fill="%s"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>%s</w:p></w:tc>`,
			docxBrandColor, runText(h, "FFFFFF", true, 21, "SimHei")))
	}
	d.body.WriteString(`</w:tr>`)
	for _, row := range rows {
		d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for _, cell := range row {
			d.body.WriteString(fmt.Sprintf(
				`<w:tc><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>%s</w:p></w:tc>`,
				runText(cell.Text, cell.Color, cell.Bold, 21, "SimSun")))
		}
		d.body.WriteString(`</w:tr>`)
	}
	d.body.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:after="0"/></w:pPr></w:p>`)
	return d
}

// HRule thick brand-colored separator rule (the Heading1 style already has a bottom rule; this is for extra separators).
func (d *Docx) HRule() *Docx {
	d.body.WriteString(fmt.Sprintf(`<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="2" w:color="%s"/></w:pBdr><w:spacing w:after="120"/></w:pPr></w:p>`, docxBrandColor))
	return d
}

// pngSize reads the real width/height from the PNG IHDR (used for proportional scaling).
func pngSize(b []byte) (int, int) {
	if len(b) < 24 || string(b[1:4]) != "PNG" {
		return 0, 0
	}
	return int(binary.BigEndian.Uint32(b[16:20])), int(binary.BigEndian.Uint32(b[20:24]))
}

// Image embeds a PNG screenshot (scaled proportionally to fit page width per IHDR, centered + caption).
func (d *Docx) Image(path string, caption string) *Docx {
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 100 {
		return d
	}
	idx := len(d.images) + 1
	img := docxImage{
		rID:   fmt.Sprintf("rIdImg%d", idx),
		name:  fmt.Sprintf("word/media/image%d.png", idx),
		bytes: b,
	}
	d.images = append(d.images, img)

	wEMU, hEMU := int64(5250000), int64(2953125)
	if pw, ph := pngSize(b); pw > 0 && ph > 0 {
		wEMU, hEMU = int64(pw)*9525, int64(ph)*9525 // px → EMU (96dpi)
		if wEMU > 5250000 {
			hEMU = hEMU * 5250000 / wEMU
			wEMU = 5250000
		}
		if hEMU > 7800000 {
			wEMU = wEMU * 7800000 / hEMU
			hEMU = 7800000
		}
	}
	d.body.WriteString(fmt.Sprintf(
		`<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="80"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="Image%d"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="%d" name="image%d.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`,
		wEMU, hEMU, idx, idx, idx, idx, img.rID, wEMU, hEMU))
	if caption != "" {
		d.body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:after="120"/></w:pPr>`)
		d.body.WriteString(runText("▲ "+caption, docxGrayColor, false, 18, "SimSun"))
		d.body.WriteString(`</w:p>`)
	}
	return d
}

// PageBreak inserts a page break.
func (d *Docx) PageBreak() *Docx {
	d.body.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
	return d
}

// ---------- packaging ----------

// Build produces the .docx byte stream.
func (d *Docx) Build() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	ct := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
  <Override PartName="/word/headerFirst.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/word/footerFirst.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
</Types>`
	if err := writeZipEntry(zw, "[Content_Types].xml", ct); err != nil {
		return nil, err
	}

	rels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`
	if err := writeZipEntry(zw, "_rels/.rels", rels); err != nil {
		return nil, err
	}

	docRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
	docRels += `<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`
	docRels += `<Relationship Id="rIdHdr1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>`
	docRels += `<Relationship Id="rIdHdrF" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="headerFirst.xml"/>`
	docRels += `<Relationship Id="rIdFtr1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>`
	docRels += `<Relationship Id="rIdFtrF" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footerFirst.xml"/>`
	for _, img := range d.images {
		docRels += fmt.Sprintf(
			`<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image%d.png"/>`,
			img.rID, indexOfImage(d.images, img.rID))
	}
	docRels += `</Relationships>`
	if err := writeZipEntry(zw, "word/_rels/document.xml.rels", docRels); err != nil {
		return nil, err
	}

	for _, img := range d.images {
		if err := writeZipBytes(zw, img.name, img.bytes); err != nil {
			return nil, err
		}
	}

	// styles.xml — industry delivery styles: body 12pt 1.3 line spacing; headings in brand color (H1 with a colored bottom rule).
	styles := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="SimSun" w:cs="Times New Roman"/><w:color w:val="%s"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:rPrDefault>
    <w:pPrDefault><w:pPr><w:spacing w:line="312" w:lineRule="auto"/></w:pPr></w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:pPr><w:jc w:val="center"/><w:spacing w:before="240" w:after="240"/></w:pPr><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="SimHei"/><w:b/><w:sz w:val="52"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:keepNext/><w:outlineLvl w:val="0"/><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="2" w:color="%s"/></w:pBdr><w:spacing w:before="360" w:after="200"/></w:pPr><w:rPr><w:rFonts w:eastAsia="SimHei" w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:b/><w:color w:val="%s"/><w:sz w:val="32"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:keepNext/><w:outlineLvl w:val="1"/><w:spacing w:before="300" w:after="140"/></w:pPr><w:rPr><w:rFonts w:eastAsia="SimHei" w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:b/><w:color w:val="%s"/><w:sz w:val="28"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:keepNext/><w:outlineLvl w:val="2"/><w:spacing w:before="220" w:after="100"/></w:pPr><w:rPr><w:rFonts w:eastAsia="SimHei" w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:b/><w:sz w:val="24"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:pPr><w:outlineLvl w:val="3"/></w:pPr><w:rPr><w:rFonts w:eastAsia="SimSun"/><w:b/><w:sz w:val="24"/></w:rPr></w:style>
  <w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/></w:style>
</w:styles>`, docxInkColor, docxBrandColor, docxBrandColor, docxBrandColor)
	if err := writeZipEntry(zw, "word/styles.xml", styles); err != nil {
		return nil, err
	}

	// header1.xml — left: report name; right: classification; brand-colored thin rule at the bottom.
	hdrRight := d.header
	if hdrRight == "" {
		hdrRight = "Internal"
	}
	if strings.Contains(hdrRight, "★") == false && hdrRight != "Internal" && hdrRight != "Public" {
		hdrRight += " ★"
	}
	hdr := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="6" w:space="2" w:color="%s"/></w:pBdr><w:tabs><w:tab w:val="right" w:pos="9062"/></w:tabs></w:pPr>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="%s"/><w:rFonts w:eastAsia="SimSun"/></w:rPr><w:t xml:space="preserve">FORANG Penetration Test Report</w:t></w:r>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="%s"/><w:rFonts w:eastAsia="SimSun"/></w:rPr><w:tab/><w:t xml:space="preserve">%s</w:t></w:r>
  </w:p>
</w:hdr>`, docxBrandColor, docxGrayColor, docxGrayColor, xmlEscape(hdrRight))
	if err := writeZipEntry(zw, "word/header1.xml", hdr); err != nil {
		return nil, err
	}

	hdrF := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p/></w:hdr>`
	if err := writeZipEntry(zw, "word/headerFirst.xml", hdrF); err != nil {
		return nil, err
	}

	ftr := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:pPr><w:jc w:val="center"/><w:pBdr><w:top w:val="single" w:sz="4" w:space="2" w:color="C9D2D8"/></w:pBdr></w:pPr>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="595959"/><w:rFonts w:eastAsia="SimSun"/></w:rPr><w:t xml:space="preserve">Page </w:t></w:r>
    <w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="595959"/><w:rFonts w:eastAsia="SimSun"/></w:rPr><w:t xml:space="preserve"> of </w:t></w:r>
    <w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> NUMPAGES </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="595959"/><w:rFonts w:eastAsia="SimSun"/></w:rPr><w:t xml:space="preserve"> pages</w:t></w:r>
  </w:p>
</w:ftr>`
	if err := writeZipEntry(zw, "word/footer1.xml", ftr); err != nil {
		return nil, err
	}

	ftrF := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p/></w:ftr>`
	if err := writeZipEntry(zw, "word/footerFirst.xml", ftrF); err != nil {
		return nil, err
	}

	doc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>%s<w:sectPr><w:titlePg/><w:headerReference w:type="default" r:id="rIdHdr1"/><w:headerReference w:type="first" r:id="rIdHdrF"/><w:footerReference w:type="default" r:id="rIdFtr1"/><w:footerReference w:type="first" r:id="rIdFtrF"/><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1418" w:right="1418" w:bottom="1418" w:left="1418" w:header="708" w:footer="708"/></w:sectPr></w:body>
</w:document>`, d.body.String())
	if err := writeZipEntry(zw, "word/document.xml", doc); err != nil {
		return nil, err
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeZipEntry(zw *zip.Writer, name, content string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, content)
	return err
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

// runsFromMarkdown converts **bold** markup into an OOXML run sequence (inheriting the default font).
func runsFromMarkdown(text string) string {
	parts := strings.Split(text, "**")
	var sb strings.Builder
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i%2 == 1 {
			sb.WriteString(fmt.Sprintf(`<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r>`, xmlEscape(part)))
		} else {
			sb.WriteString(fmt.Sprintf(`<w:r><w:t xml:space="preserve">%s</w:t></w:r>`, xmlEscape(part)))
		}
	}
	return sb.String()
}

func indexOfImage(images []docxImage, rID string) int {
	for i, img := range images {
		if img.rID == rID {
			return i + 1
		}
	}
	return 1
}

func writeZipBytes(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
