// Read Vesta over PC/SC with an independent ES10 implementation.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/damonto/euicc-go/driver/ccid"
	"github.com/damonto/euicc-go/lpa"
)

func inspect() error {
	channel := ccid.New()
	readers, err := channel.ListReaders()
	if err != nil {
		return err
	}
	var matches []string
	for _, reader := range readers {
		if strings.HasPrefix(reader, "Vesta ") {
			matches = append(matches, reader)
		}
	}
	if len(matches) != 1 {
		return fmt.Errorf("expected one Vesta reader, found %q", matches)
	}
	if err := channel.SetReader(matches[0]); err != nil {
		return err
	}
	client, err := lpa.New(&lpa.Options{Channel: channel})
	if err != nil {
		return err
	}
	defer client.Close()
	eid, err := client.EID()
	if err != nil {
		return fmt.Errorf("GetEID: %w", err)
	}
	profiles, err := client.ListProfile(nil, nil)
	if err != nil {
		return fmt.Errorf("GetProfilesInfo: %w", err)
	}
	notifications, err := client.ListNotification()
	if err != nil {
		return fmt.Errorf("ListNotification: %w", err)
	}
	fmt.Printf("reader=%q EID=%X profiles=%d notifications=%d\n", matches[0], eid, len(profiles), len(notifications))
	for _, profile := range profiles {
		fmt.Printf("ICCID=%s state=%v name=%q\n", profile.ICCID, profile.ProfileState, profile.ProfileName)
	}
	return nil
}

func main() {
	if err := inspect(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
