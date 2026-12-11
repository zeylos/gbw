package pinentry

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/zeylos/gbw/internal/assuan"
	"github.com/zeylos/gbw/internal/locked"
)

// maxSkipped bounds the S and comment lines that one step accepts.
const maxSkipped = 1000

type dialogue struct {
	w  io.Writer
	rd *assuan.Reader
}

func replyError(resp assuan.Response) error {
	if resp.Code == CodeCancelled {
		return ErrCancelled
	}
	return &Error{Code: resp.Code, Text: resp.Text}
}

func readError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrExited
	}
	return fmt.Errorf("pinentry: %w", err)
}

// next returns the next reply that is not a status or comment line.
func (d *dialogue) next() (assuan.Response, error) {
	for range maxSkipped {
		resp, err := d.rd.ReadResponse()
		if err != nil {
			return resp, readError(err)
		}
		if resp.Kind != assuan.KindStatus && resp.Kind != assuan.KindComment {
			return resp, nil
		}
	}
	return assuan.Response{}, fmt.Errorf("%w: too many status lines", ErrUnexpected)
}

// unexpected builds the error for a reply that does not fit the step. A D line stays unread.
func (d *dialogue) unexpected(resp assuan.Response) error {
	switch resp.Kind {
	case assuan.KindErr:
		return replyError(resp)
	case assuan.KindInquire:
		_ = assuan.WriteCommand(d.w, "CAN", "")
		return ErrInquire
	}
	return fmt.Errorf("%w: %s line", ErrUnexpected, resp.Kind)
}

func (d *dialogue) expectOK() error {
	resp, err := d.next()
	if err != nil {
		return err
	}
	if resp.Kind != assuan.KindOK {
		return d.unexpected(resp)
	}
	return nil
}

func (d *dialogue) send(name, arg string) error {
	if err := assuan.WriteCommand(d.w, name, arg); err != nil {
		if errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed) {
			return ErrExited
		}
		return fmt.Errorf("pinentry: write %s: %w", name, err)
	}
	return nil
}

func (d *dialogue) command(name, arg string) error {
	if err := d.send(name, arg); err != nil {
		return err
	}
	return d.expectOK()
}

// optionalCommand sends a command and goes on when the program replies with an error: an old or unusual
// pinentry program can refuse an option that it does not know.
func (d *dialogue) optionalCommand(name, arg string) error {
	if err := d.send(name, arg); err != nil {
		return err
	}
	resp, err := d.next()
	if err != nil {
		return err
	}
	if resp.Kind != assuan.KindOK && resp.Kind != assuan.KindErr {
		return d.unexpected(resp)
	}
	return nil
}

// setup reads the greeting and sends the SET commands, one at a time.
func (d *dialogue) setup(req Request) error {
	if err := d.expectOK(); err != nil {
		return err
	}
	if loc := req.Env[LocaleKey]; validLocale(loc) && utf8Locale(loc) {
		if err := d.optionalCommand("OPTION", "lc-ctype="+loc); err != nil {
			return err
		}
	}
	title := req.Title
	if title == "" {
		title = "gbw"
	}
	if err := d.command("SETTITLE", title); err != nil {
		return err
	}
	if err := d.command("SETPROMPT", req.Prompt); err != nil {
		return err
	}
	if err := d.command("SETDESC", req.Desc); err != nil {
		return err
	}
	if req.OKText != "" {
		if err := d.command("SETOK", req.OKText); err != nil {
			return err
		}
	}
	if req.CancelText != "" {
		if err := d.command("SETCANCEL", req.CancelText); err != nil {
			return err
		}
	}
	if req.Error != "" {
		return d.command("SETERROR", req.Error)
	}
	return nil
}

func (d *dialogue) getPin(req Request) (*locked.Buffer, error) {
	if err := d.setup(req); err != nil {
		return nil, err
	}
	if err := d.send("GETPIN", ""); err != nil {
		return nil, err
	}
	secret, err := assuan.NewSecret()
	if err != nil {
		return nil, fmt.Errorf("pinentry: %w", err)
	}
	defer secret.Destroy()
	for range maxSkipped {
		resp, err := d.rd.ReadResponse()
		if err != nil {
			return nil, readError(err)
		}
		switch resp.Kind {
		case assuan.KindStatus, assuan.KindComment:
		case assuan.KindData:
			if err := d.rd.ReadData(secret); err != nil {
				return nil, readError(err)
			}
		case assuan.KindOK:
			return secret.Take()
		default:
			return nil, d.unexpected(resp)
		}
	}
	return nil, fmt.Errorf("%w: too many lines", ErrUnexpected)
}

func (d *dialogue) confirm(req Request) (bool, error) {
	if err := d.setup(req); err != nil {
		return false, err
	}
	if err := d.send("CONFIRM", ""); err != nil {
		return false, err
	}
	resp, err := d.next()
	if err != nil {
		return false, err
	}
	switch {
	case resp.Kind == assuan.KindOK:
		return true, nil
	case resp.Kind == assuan.KindErr && (resp.Code == CodeCancelled || resp.Code == CodeNotConfirmed):
		return false, nil
	}
	return false, d.unexpected(resp)
}

// bye ends the dialogue. A reply is not required.
func (d *dialogue) bye() {
	if d.send("BYE", "") == nil {
		_, _ = d.rd.ReadResponse()
	}
}
