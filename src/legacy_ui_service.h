#pragma once

#include "legacy_ui.grpc.pb.h"

class UiService;

class LegacyUiService final : public shoof_legacy::UI::Service {
public:
    explicit LegacyUiService(UiService& service);

private:
    grpc::Status Subscribe(grpc::ServerContext*, const shoof_legacy::ClientConfig*,
                           shoof_legacy::ClientConfig*) override;
    grpc::Status Ping(grpc::ServerContext*, const shoof_legacy::PingRequest*,
                      shoof_legacy::PingReply*) override;
    grpc::Status Notifications(
        grpc::ServerContext*,
        grpc::ServerReaderWriter<shoof_legacy::Notification, shoof_legacy::NotificationReply>*) override;
    grpc::Status AskRule(grpc::ServerContext*, const shoof_legacy::Connection*, shoof_legacy::Rule*) override;

    UiService& service_;
};
