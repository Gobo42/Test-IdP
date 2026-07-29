package users

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pelletier/go-toml/v2"

	"testidp/internal/storage"
)

const nameIDTransactionVersion = 1

type nameIDTransaction struct {
	Version  int    `toml:"version"`
	Users    string `toml:"users_base64"`
	Registry string `toml:"registry_base64"`
}

func commitUsersAndRegistry(
	usersPath string,
	registryPath string,
	transactionPath string,
	usersBytes []byte,
	registryBytes []byte,
) error {
	transactionBody, err := toml.Marshal(nameIDTransaction{
		Version:  nameIDTransactionVersion,
		Users:    base64.StdEncoding.EncodeToString(usersBytes),
		Registry: base64.StdEncoding.EncodeToString(registryBytes),
	})
	if err != nil {
		return fmt.Errorf("encode persistent NameID transaction: %w", err)
	}
	if err := writePrivateBytes(transactionPath, transactionBody); err != nil {
		return fmt.Errorf("write persistent NameID transaction: %w", err)
	}
	if err := writePrivateBytes(registryPath, registryBytes); err != nil {
		return fmt.Errorf("replace persistent NameID registry: %w", err)
	}
	if err := writePrivateBytes(usersPath, usersBytes); err != nil {
		return fmt.Errorf("replace users file: %w", err)
	}
	if err := os.Remove(transactionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove persistent NameID transaction: %w", err)
	}
	return nil
}

func recoverNameIDTransaction(usersPath, registryPath, transactionPath string) error {
	body, err := os.ReadFile(transactionPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read persistent NameID transaction: %w", err)
	}
	var transaction nameIDTransaction
	if err := toml.Unmarshal(body, &transaction); err != nil {
		return fmt.Errorf("parse persistent NameID transaction: %w", err)
	}
	if transaction.Version != nameIDTransactionVersion {
		return fmt.Errorf(
			"unsupported persistent NameID transaction version %d",
			transaction.Version,
		)
	}
	usersBytes, err := base64.StdEncoding.DecodeString(transaction.Users)
	if err != nil {
		return fmt.Errorf("decode users transaction payload: %w", err)
	}
	registryBytes, err := base64.StdEncoding.DecodeString(transaction.Registry)
	if err != nil {
		return fmt.Errorf("decode registry transaction payload: %w", err)
	}
	if err := writePrivateBytes(registryPath, registryBytes); err != nil {
		return fmt.Errorf("recover persistent NameID registry: %w", err)
	}
	if err := writePrivateBytes(usersPath, usersBytes); err != nil {
		return fmt.Errorf("recover users file: %w", err)
	}
	if err := os.Remove(transactionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove recovered persistent NameID transaction: %w", err)
	}
	return nil
}

func writePrivateBytes(path string, body []byte) error {
	return storage.WriteAtomic(path, 0o600, func(writer io.Writer) error {
		_, err := writer.Write(body)
		return err
	})
}
