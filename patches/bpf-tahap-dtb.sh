cat >> arch/arm64/boot/dts/qcom-sdm845/sdm845-sde.dtsi <<'D'

&mdss_mdp {
	qcom,sde-ubwc-static = <0x1e>;
	qcom,sde-ubwc-swizzle = <0x6>;
	qcom,sde-ubwc-bw-calc-version = <0x1>;
};
&mdss_dsi_phy0 {
	/delete-property/ qcom,panel-allow-phy-poweroff;
	/delete-property/ qcom,dsi-phy-regulator-min-datarate-bps;
};
&mdss_dsi_phy1 {
	/delete-property/ qcom,panel-allow-phy-poweroff;
	/delete-property/ qcom,dsi-phy-regulator-min-datarate-bps;
};
D
cat >> arch/arm64/boot/dts/qcom-sdm845/sdm845-sde.dtsi <<'D'

&mdss_mdp {
	qcom,sde-min-llcc-ib-kbps = <6400000>;
	qcom,sde-min-dram-ib-kbps = <6400000>;
};
D
