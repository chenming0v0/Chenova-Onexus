// SPDX-License-Identifier: AGPL-3.0-only
import fixture from "./transport-public.json" with {type:"json"};
// 后端只测试公开材料的存储和边界；SPKI 与设备身份绑定由端侧 TLS 用例验证。
export function transportIdentity(device,renewed=false) {
  return {...(renewed?fixture.renewed_transport_identity:fixture.transport_identity),server_name:`d-${device.slice(0,32)}.${device.slice(32)}.devices.ornova.invalid`};
}
