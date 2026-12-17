package audit

import "github.com/sirupsen/logrus"

var _ Logger = (*MockLogger)(nil)

type MockLogger struct {
	logger  *logrus.Logger
	Records []Record
}

func NewMockLogger(logger *logrus.Logger) *MockLogger {
	return &MockLogger{logger: logger}
}

func (m *MockLogger) Log(record Record) {
	m.Records = append(m.Records, record)
	logRecord(m.logger, record)
}
