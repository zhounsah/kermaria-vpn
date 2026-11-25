export type HaAdministrationMode = "configuration-history" | "windows-engine" | "unavailable";
export type CommercialSession={authenticated:true;administratorId:string;role:"admin";authenticationMode:"password"|"legacy_token";haAdministrationMode?:HaAdministrationMode;ingressVipAdministrationEnabled?:boolean;ingressPreferenceAdministrationEnabled?:boolean;ingressRuntimeObservationEnabled?:boolean;engineAdmissionMaintenanceEnabled?:boolean};
export function parseCommercialSession(value:unknown,expectedMode:"password"|"legacy_token"):CommercialSession {
 if(!value||typeof value!=="object")throw new Error("invalid_session");
 const s=value as Record<string,unknown>;
 if(s.authenticated!==true||s.role!=="admin"||s.authenticationMode!==expectedMode||typeof s.administratorId!=="string"||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(s.administratorId))throw new Error("invalid_session");
 const session: CommercialSession = {authenticated:true,administratorId:s.administratorId,role:"admin",authenticationMode:expectedMode};
 if ("haAdministrationMode" in s) {
  const advertised = s.haAdministrationMode;
  session.haAdministrationMode = advertised === "configuration-history" || advertised === "windows-engine" ? advertised : "unavailable";
 }
 if (typeof s.ingressVipAdministrationEnabled === "boolean") session.ingressVipAdministrationEnabled = s.ingressVipAdministrationEnabled;
 if (typeof s.ingressPreferenceAdministrationEnabled === "boolean") session.ingressPreferenceAdministrationEnabled = s.ingressPreferenceAdministrationEnabled;
 if (typeof s.ingressRuntimeObservationEnabled === "boolean") session.ingressRuntimeObservationEnabled = s.ingressRuntimeObservationEnabled;
 if (typeof s.engineAdmissionMaintenanceEnabled === "boolean") session.engineAdmissionMaintenanceEnabled = s.engineAdmissionMaintenanceEnabled;
 return session;
}
