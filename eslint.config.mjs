import firebaseRulesPlugin from "@firebase/eslint-plugin-security-rules";

const recommended = firebaseRulesPlugin.configs["flat/recommended"];

export default [
  {
    ignores: [
      "node_modules/**",
      "dist/**",
      "mobile_capacitor/**",
      "shared/firebase-bundle.js",
    ],
  },
  ...(Array.isArray(recommended) ? recommended : [recommended]),
];
