package client

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/b2dennis/storii/internal/vault"
)

// TrashItem is a deleted item's last ciphertext, as GET /api/v2/trash returns it.
type TrashItem struct {
	ID        string    `json:"id"`
	Data      string    `json:"data"`
	DeletedAt time.Time `json:"deleted_at"`
}

// Trash lists deleted items that can still be restored, newest first, and for how many days they're kept.
func (a *API) Trash(ctx context.Context) ([]TrashItem, int, error) {
	var r struct {
		Items []TrashItem `json:"items"`
		Days  int         `json:"days"`
	}
	err := a.call(ctx, http.MethodGet, "/api/v2/trash", nil, &r)
	return r.Items, r.Days, err
}

// EmptyTrash forgets deleted items for good: the given ids, or all of them.
func (a *API) EmptyTrash(ctx context.Context, ids []string) error {
	if ids == nil {
		ids = []string{}
	}
	return a.call(ctx, http.MethodDelete, "/api/v2/trash", map[string]any{"ids": ids}, nil)
}

// Deleted is a decrypted trash entry.
type Deleted struct {
	Entry
	DeletedAt time.Time
	Share     string // the share it was deleted from, or "" for the personal vault
	data      string
}

// Trash lists the deleted items this account can read, from its vault and its shares, newest first.
func (v *Vault) Trash(ctx context.Context) ([]Deleted, int, error) {
	items, days, err := v.state.API().Trash(ctx)
	if err != nil {
		return nil, 0, err
	}
	var out []Deleted
	add := func(share string, t TrashItem, pt []byte, err error) {
		if err != nil {
			return
		}
		if it, err := vault.UnmarshalItem(pt); err == nil {
			out = append(out, Deleted{Entry: Entry{t.ID, it}, DeletedAt: t.DeletedAt, Share: share, data: t.Data})
		}
	}
	for _, t := range items {
		pt, err := vault.DecryptItem(v.key, t.ID, t.Data)
		add("", t, pt, err)
	}
	for _, sid := range slices.Sorted(maps.Keys(v.shareKeys)) {
		list, err := v.state.API().ShareTrash(ctx, sid)
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			continue // a server from before shared trash, or the share just went away
		} else if err != nil {
			return nil, 0, err
		}
		for _, t := range list {
			pt, err := vault.DecryptShareItem(v.shareKeys[sid], sid, t.ID, t.Data)
			add(sid, t, pt, err)
		}
	}
	slices.SortStableFunc(out, func(a, b Deleted) int { return b.DeletedAt.Compare(a.DeletedAt) })
	return out, days, nil
}

// Restore puts deleted items back exactly as they were, under their old ids and in the place they were deleted from.
func (v *Vault) Restore(ctx context.Context, items ...Deleted) error {
	writes := make([]Write, len(items))
	plain := map[string]vault.Item{}
	place := map[string]string{}
	for i, d := range items {
		writes[i] = Write{ID: d.ID, Data: d.data}
		plain[d.ID] = d.Item
		place[d.ID] = d.Share
	}
	return v.writeTo(ctx, writes, plain, func(id string) string { return place[id] })
}

// EmptyTrash forgets deleted items for good: the given ones, or the whole trash (personal and shares') when none
// are given.
func (v *Vault) EmptyTrash(ctx context.Context, items ...Deleted) error {
	if len(items) == 0 {
		if err := v.state.API().EmptyTrash(ctx, nil); err != nil {
			return err
		}
		for sid := range v.shareKeys {
			var ae *APIError
			if err := v.state.API().EmptyShareTrash(ctx, sid, nil); err != nil && !(errors.As(err, &ae) && ae.Status == http.StatusNotFound) {
				return err
			}
		}
		return nil
	}
	ids := map[string][]string{}
	for _, d := range items {
		ids[d.Share] = append(ids[d.Share], d.ID)
	}
	for sid, list := range ids {
		var err error
		if sid == "" {
			err = v.state.API().EmptyTrash(ctx, list)
		} else {
			err = v.state.API().EmptyShareTrash(ctx, sid, list)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
